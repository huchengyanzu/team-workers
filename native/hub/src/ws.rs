use axum::{
    extract::{
        State,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::StatusCode,
    response::Response,
};
use parking_lot::{Mutex, RwLock};
use serde_json::{Value, json};
use sqlx::Row;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tw_protocol::{DeviceFrame, HEARTBEAT_SECS, HubFrame, MAX_FRAME, OFFLINE_SECS, new_id, sha256};

use crate::{App, api::Error, db::now};

const LOST: &str = "connection lost; execution unknown";

pub struct Device {
    pub id: String,
    pub owner: i64,
    info: RwLock<Value>,
    last: RwLock<Instant>,
    tx: mpsc::Sender<Outbound>,
    pub wire: mpsc::Sender<Message>,
    pub generation: String,
    slots: Arc<Semaphore>,
    blocks: Arc<Semaphore>,
    stop: CancellationToken,
    close: Mutex<Option<CloseFrame>>,
}

struct Pending {
    reply: oneshot::Sender<Value>,
    persistent: bool,
    _permit: OwnedSemaphorePermit,
}

struct Outbound {
    id: String,
    tool: String,
    args: Value,
    grant: i64,
    pending: Pending,
}

impl Device {
    pub fn disconnect(&self, code: u16, reason: &'static str) {
        *self.close.lock() = Some(CloseFrame {
            code,
            reason: reason.into(),
        });
        self.stop.cancel();
    }
    pub fn live(&self) -> bool {
        !self.stop.is_cancelled() && self.last.read().elapsed().as_secs() < OFFLINE_SECS
    }
    pub fn info(&self) -> Value {
        self.info.read().clone()
    }

    /// Persistent calls stay in flight after the HTTP wait expires. Relay blocks
    /// are transient and never put file chunks in SQLite.
    pub async fn call(
        &self,
        tool: &str,
        args: Value,
        grant: i64,
        persistent: bool,
    ) -> Result<Value, Error> {
        if !self.live() {
            return Err(Error::offline());
        }
        let slots = if persistent {
            &self.slots
        } else {
            &self.blocks
        };
        let permit = slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::busy())?;
        let id = new_id(if persistent { "task" } else { "block" });
        let (reply, rx) = oneshot::channel();
        let pending = Pending {
            reply,
            persistent,
            _permit: permit,
        };
        self.tx
            .try_send(Outbound {
                id: id.clone(),
                tool: tool.into(),
                args,
                grant,
                pending,
            })
            .map_err(|e| {
                if matches!(e, mpsc::error::TrySendError::Full(_)) {
                    Error::busy()
                } else {
                    Error::offline()
                }
            })?;
        let secs = if persistent {
            15
        } else if tool == "transfer" {
            75
        } else {
            10
        };
        match timeout(Duration::from_secs(secs), rx).await {
            Ok(Ok(result)) if persistent => {
                Ok(json!({"task_id":id,"state":"done","result":result}))
            }
            Ok(Ok(result)) => Ok(result),
            Err(_) if persistent => {
                Ok(json!({"task_id":id,"state":"timeout","hint":format!("GET /api/tasks/{id}")}))
            }
            _ if persistent => Err(Error(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"task_id":id,"error":LOST}),
            )),
            _ => Err(Error::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "transfer interrupted, check state before retrying",
            )),
        }
    }
}

pub async fn upgrade(State(app): State<App>, ws: WebSocketUpgrade) -> Response {
    ws.max_frame_size(MAX_FRAME)
        .max_message_size(MAX_FRAME)
        .on_upgrade(move |socket| serve(app, socket))
}

async fn send(ws: &mut WebSocket, msg: Message) -> anyhow::Result<()> {
    timeout(Duration::from_secs(15), ws.send(msg)).await??;
    Ok(())
}

async fn register(
    app: &App,
    auth: DeviceFrame,
) -> Result<
    Option<(
        Arc<Device>,
        mpsc::Receiver<Outbound>,
        mpsc::Receiver<Message>,
    )>,
    Error,
> {
    let DeviceFrame::Auth {
        device_id,
        key,
        info,
        platform,
    } = auth
    else {
        return Ok(None);
    };
    if key.is_empty() || key.len() > 512 || device_id.len() > 128 || platform.len() > 256 {
        return Ok(None);
    }
    let info = Value::Object(info);
    let _guard = app.registration.lock().await;
    let row = sqlx::query(
        "SELECT d.key_hash,d.owner_id FROM devices d JOIN users u ON u.id=d.owner_id
        WHERE d.device_id=? AND d.enabled=1 AND u.enabled=1",
    )
    .bind(&device_id)
    .fetch_optional(&app.db)
    .await?;
    let Some(row) = row else { return Ok(None) };
    if !bool::from(
        sha256(key)
            .as_bytes()
            .ct_eq(row.get::<&str, _>("key_hash").as_bytes()),
    ) {
        return Ok(None);
    }
    let owner = row.get("owner_id");
    let (tx, rx) = mpsc::channel(32);
    let (wire, frames) = mpsc::channel(24);
    let dev = Arc::new(Device {
        wire,
        generation: new_id("connection"),
        id: device_id,
        owner,
        info: RwLock::new(info),
        last: RwLock::new(Instant::now()),
        tx,
        slots: Arc::new(Semaphore::new(64)),
        blocks: Arc::new(Semaphore::new(4)),
        stop: app.shutdown.child_token(),
        close: Default::default(),
    });
    online(app, &dev).await?;
    app.audit
        .device(
            "device_online",
            &dev.id,
            owner,
            &format!("platform={platform}"),
        )
        .await?;
    if let Some(old) = app.connections.write().insert(dev.id.clone(), dev.clone()) {
        old.disconnect(4000, "replaced");
    }
    crate::work::presence(app, &dev, "online").await;
    Ok(Some((dev, rx, frames)))
}

async fn online(app: &App, dev: &Device) -> Result<(), Error> {
    let info = dev.info.read().to_string();
    sqlx::query("UPDATE devices SET status='online',info_json=?,last_seen=? WHERE device_id=? AND owner_id=? AND enabled=1")
        .bind(info).bind(now()).bind(&dev.id).bind(dev.owner).execute(&app.db).await?;
    Ok(())
}

async fn serve(app: App, mut socket: WebSocket) {
    let first = tokio::select! {
        _=app.shutdown.cancelled()=>return,
        msg=timeout(Duration::from_secs(15),socket.recv())=>msg
    };
    let auth = match first {
        Ok(Some(Ok(Message::Text(text)))) if text.len() <= tw_protocol::MAX_BODY => {
            serde_json::from_str(&text).ok()
        }
        _ => None,
    };
    let pair = match auth {
        Some(msg) => register(&app, msg).await.ok().flatten(),
        None => None,
    };
    let Some((dev, rx, frames)) = pair else {
        let _ = send(
            &mut socket,
            Message::Text(
                json!({"type":"auth_ack","ok":false,"reason":"invalid device or key"})
                    .to_string()
                    .into(),
            ),
        )
        .await;
        return;
    };
    let mut pending = HashMap::new();
    let _ = channel(&app, &dev, &mut socket, rx, frames, &mut pending).await;
    dev.stop.cancel();
    for (id, slot) in pending {
        if slot.persistent {
            let _ = sqlx::query(
                "UPDATE tasks SET state='failed',error=?,finished_at=?
                    WHERE task_id=? AND device_id=? AND owner_id=? AND state='dispatched'",
            )
            .bind(LOST)
            .bind(now())
            .bind(id)
            .bind(&dev.id)
            .bind(dev.owner)
            .execute(&app.db)
            .await;
        }
    }
    {
        let _guard = app.registration.lock().await;
        let current = app
            .connections
            .read()
            .get(&dev.id)
            .is_some_and(|d| Arc::ptr_eq(d, &dev));
        if current {
            let _ =
                sqlx::query("UPDATE devices SET status='offline' WHERE device_id=? AND owner_id=?")
                    .bind(&dev.id)
                    .bind(dev.owner)
                    .execute(&app.db)
                    .await;
            let _ = app
                .audit
                .device("device_offline", &dev.id, dev.owner, "")
                .await;
            app.connections.write().remove(&dev.id);
            crate::work::presence(&app, &dev, "offline").await;
        }
    }
    let close = dev.close.lock().take();
    let _ = timeout(Duration::from_secs(1), socket.send(Message::Close(close))).await;
}

async fn channel(
    app: &App,
    dev: &Arc<Device>,
    ws: &mut WebSocket,
    mut rx: mpsc::Receiver<Outbound>,
    mut frames: mpsc::Receiver<Message>,
    pending: &mut HashMap<String, Pending>,
) -> anyhow::Result<()> {
    let ack = json!({"type":"auth_ack","ok":true,"device_id":dev.id});
    send(ws, Message::Text(ack.to_string().into())).await?;
    let mut ping = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECS));
    ping.tick().await;
    let mut reap = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _=dev.stop.cancelled()=>break,
            _=reap.tick()=>{
                pending.retain(|_,slot|slot.persistent||!slot.reply.is_closed());
                if !dev.live(){dev.disconnect(4004,"heartbeat timeout");break;}
            }
            _=ping.tick()=>send(ws,Message::Ping(Default::default())).await?,
            Some(frame)=frames.recv()=>{ if dev.stop.is_cancelled(){break;} send(ws,frame).await?; }
            Some(call)=rx.recv()=>{
                if dev.stop.is_cancelled(){break;}
                if !call.pending.persistent && call.pending.reply.is_closed(){continue;}
                if call.pending.persistent {
                    let mut saved=call.args.clone();
                    if call.tool=="file_write" { saved.as_object_mut().unwrap().remove("content_b64"); }
                    let n=sqlx::query("INSERT INTO tasks(task_id,device_id,tool,args_json,state,created_at,owner_id,grant_id)
                        SELECT ?,device_id,?,?,'dispatched',?,owner_id,? FROM devices WHERE device_id=? AND owner_id=? AND enabled=1")
                        .bind(&call.id).bind(&call.tool).bind(saved.to_string()).bind(now()).bind(call.grant)
                        .bind(&dev.id).bind(dev.owner).execute(&app.db).await?.rows_affected();
                    if n!=1 {continue;}
                }
                let args=match call.args {Value::Object(m)=>m,_=>unreachable!("validated command arguments")};
                let frame=HubFrame::Command{task_id:call.id.clone(),tool:call.tool,arguments:args};
                pending.insert(call.id,call.pending);
                if dev.stop.is_cancelled(){break;}
                send(ws,Message::Text(serde_json::to_string(&frame)?.into())).await?;
            }
            frame=ws.recv()=>{
                if dev.stop.is_cancelled(){break;}
                let text=match frame {
                    Some(Ok(Message::Text(text)))=>text,
                    Some(Ok(Message::Ping(_)|Message::Pong(_)))=>continue,
                    Some(Ok(Message::Binary(data)))=>{app.transfers.binary(dev,data); continue;},
                    _=>break
                };
                let Ok(frame)=serde_json::from_str::<DeviceFrame>(&text) else{continue};
                match frame {
                    DeviceFrame::Heartbeat{info} if text.len()<=tw_protocol::MAX_BODY=>{
                        if !info.is_empty(){*dev.info.write()=Value::Object(info);}
                        *dev.last.write()=Instant::now();
                        let _guard=app.registration.lock().await;
                        if !dev.stop.is_cancelled(){online(app,dev).await.map_err(|_|anyhow::anyhow!("heartbeat failed"))?;}
                    }
                    DeviceFrame::Xfer{fields} if text.len()<=65536=>app.transfers.control(dev,Value::Object(fields)),
                    DeviceFrame::Result{task_id,fields}=>{
                        let Some(slot)=pending.get(&task_id) else {
                            if !task_id.starts_with("block-"){
                                let _=app.audit.device("task_result_rejected",&dev.id,dev.owner,"unknown or stale task").await;
                            }
                            continue;
                        };
                        let result=Value::Object(fields);
                        if slot.persistent{
                            let state=if result["ok"]==true {"done"}else{"failed"};
                            let n=sqlx::query("UPDATE tasks SET result_json=?,state=?,finished_at=?
                                WHERE task_id=? AND device_id=? AND owner_id=? AND state='dispatched'")
                                .bind(result.to_string()).bind(state).bind(now()).bind(&task_id).bind(&dev.id).bind(dev.owner)
                                .execute(&app.db).await?.rows_affected();
                            if n!=1 {pending.remove(&task_id);continue;}
                        }
                        if let Some(slot)=pending.remove(&task_id){let _=slot.reply.send(result);}
                    }
                    _=>{}
                }
            }
        }
    }
    Ok(())
}
