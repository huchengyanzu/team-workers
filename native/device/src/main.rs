//! A paired team-workers device. Commands and disk I/O run independently of
//! WebSocket keepalives. A config change creates a new executor and root set.
mod config;
mod exec;
use tw_files::{files, transfer};
mod info;
mod lan;
#[cfg(target_os = "macos")]
mod login;
mod peer;
mod policy;
mod tools;
mod web;
#[cfg(windows)]
mod windows;

use crate::{config::Config, exec::Executor, files::Files, info::Sampler};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use parking_lot::{Mutex, RwLock};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};
use tokio_util::sync::CancellationToken;
use tw_protocol::{DeviceFrame, HEARTBEAT_SECS, HubFrame, MAX_FRAME};

#[derive(Parser)]
#[command(version, about = "team-workers paired device (Rust)")]
struct Args {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    once: bool,
    #[arg(long,default_value_t=0,allow_hyphen_values=true,value_parser=clap::value_parser!(i32).range(-1..=65535))]
    web_port: i32,
    #[arg(long)]
    no_web: bool,
    #[arg(long)]
    no_browser: bool,
    #[arg(long)]
    open_browser: bool,
    /// Verify offline interpreters, package managers and a temporary venv, then exit.
    #[arg(long)]
    runtime_check: bool,
    /// Prepare the embedded tools without starting the device.
    #[arg(long)]
    prepare_runtime: bool,
}

type App = Arc<Device>;
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
struct Device {
    lan: RwLock<Option<Arc<lan::Service>>>,
    lan_error: RwLock<String>,
    path: PathBuf,
    config: watch::Sender<Arc<Config>>,
    status: RwLock<(&'static str, &'static str, u64)>,
    sampler: Arc<Mutex<Sampler>>,
    stop: CancellationToken,
}
impl Device {
    fn set(&self, state: &'static str, error: &'static str) {
        *self.status.write() = (state, error, info::timestamp());
    }
}
struct Runtime {
    cfg: Arc<Config>,
    executor: Executor,
    files: Arc<Files>,
    policy: Option<Arc<policy::Policy>>,
}

impl Runtime {
    fn new(cfg: Arc<Config>) -> Result<Self> {
        Ok(Self {
            executor: Executor::new(&cfg),
            files: Arc::new(cfg.files()?),
            policy: policy::Policy::load(&cfg)?.map(Arc::new),
            cfg,
        })
    }
    async fn execute(
        &self,
        id: &str,
        tool: &str,
        mut args: Value,
        scope: Option<&CancellationToken>,
    ) -> Result<Value> {
        if tool == "start_job" && args.get("recipe").is_some() {
            let cfg = self.cfg.clone();
            args = tokio::task::spawn_blocking(move || info::recipe(&cfg, &args)).await??;
        }
        let verdict = self.policy.as_ref().map(|policy| policy.check(tool, &args));
        let mut result = if let Some(rejection) =
            verdict.as_ref().and_then(|v| v.rejection.as_ref())
        {
            rejection.clone()
        } else {
            let result = if matches!(tool, "file_read" | "file_write" | "file_list" | "transfer") {
                let files = self.files.clone();
                let tool = tool.to_owned();
                let params = args.clone();
                tokio::task::spawn_blocking(move || files.dispatch(&tool, &params)).await?
            } else {
                match scope {
                    Some(token) => self.executor.dispatch_scoped(tool, &args, token).await,
                    None => self.executor.dispatch(tool, &args).await,
                }
            };
            result.unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()}))
        };
        result["risk"] = json!(verdict.as_ref().map_or("green", |v| v.risk));
        if let (Some(policy), Some(v)) = (&self.policy, verdict)
            && tokio::task::block_in_place(|| policy.audit(id, tool, &args, &v, &result)).is_err()
        {
            eprintln!("[device] 本地审计写入失败");
        }
        Ok(result)
    }
    async fn command(&self, task_id: String, tool: String, args: Value) -> Message {
        let mut result = self
            .execute(&task_id, &tool, args, None)
            .await
            .unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()}));
        if matches!(tool.as_str(), "exec" | "start_job") {
            result["execution"] = exec::context();
        }
        result["type"] = json!("result");
        result["task_id"] = json!(task_id);
        let text = result.to_string();
        if text.len() > MAX_FRAME {
            return failure(&task_id, "response too large");
        }
        Message::Text(text.into())
    }
}

fn failure(id: &str, error: &str) -> Message {
    Message::Text(
        json!({"type":"result","task_id":id,"ok":false,"error":error})
            .to_string()
            .into(),
    )
}

async fn send(ws: &mut Socket, message: Message) -> Result<()> {
    timeout(Duration::from_secs(15), ws.send(message)).await??;
    Ok(())
}

async fn connected(app: &App, run: &Arc<Runtime>) -> Result<()> {
    let cfg = &run.cfg;
    let info = info::heartbeat(&app.sampler, cfg, &run.executor).await;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let (mut ws, _) = timeout(
        Duration::from_secs(10),
        connect_async_with_config(cfg.server_url.as_str(), Some(config), true),
    )
    .await??;
    let auth = json!({"type":"auth","device_id":cfg.device_id,"key":cfg.key,"info":info,
        "platform":if cfg.platform.is_empty(){info["platform"].as_str().unwrap_or("")}else{&cfg.platform}});
    send(&mut ws, Message::Text(auth.to_string().into())).await?;
    let ack = timeout(Duration::from_secs(10), ws.next())
        .await?
        .context("missing ack")??;
    match serde_json::from_str::<HubFrame>(ack.to_text()?)? {
        HubFrame::AuthAck {
            ok: true,
            device_id,
            ..
        } if device_id.is_empty() || device_id == cfg.device_id => {}
        _ => {
            app.set("auth_failed", "设备 ID 或密钥无效");
            eprintln!("[device] 设备认证失败");
            return Ok(());
        }
    }
    app.set("online", "");
    println!("[device] 已上线 {}", cfg.device_id);
    let mut commands = JoinSet::new();
    let (tx, mut rx) = mpsc::channel::<Message>(8);
    let mut peers = peer::Endpoint::new(run.files.clone(), tx.clone(), run.policy.clone());
    let mut pulse = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECS));
    pulse.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    pulse.tick().await;
    let mut last_rx = Instant::now();
    loop {
        tokio::select! {
            _=pulse.tick()=>{
                peers.reap();
                ensure!(last_rx.elapsed()<Duration::from_secs(45),"Hub heartbeat timeout");
                send(&mut ws,Message::Ping(Default::default())).await?;
                let app=app.clone();
                let run=run.clone();
                let tx=tx.clone();
                commands.spawn(async move{
                    let info=info::heartbeat(&app.sampler,&run.cfg,&run.executor).await;
                    if let Value::Object(info)=info {
                        let frame=DeviceFrame::Heartbeat{info};
                        if let Ok(raw)=serde_json::to_string(&frame){let _=tx.send(Message::Text(raw.into())).await;}
                    }
                });
            }
            Some(msg)=rx.recv()=>send(&mut ws,msg).await?,
            Some(res)=commands.join_next()=>{if res.is_err(){eprintln!("[device] 任务中断");}}
            packet=ws.next()=>{
                let Some(packet)=packet else{break};
                last_rx=Instant::now();
                let text=match packet? {
                    Message::Text(text)=>text,
                    Message::Binary(data)=>{peers.binary(data);continue;}
                    Message::Close(_)=>break,
                    Message::Ping(_)=>{ws.flush().await?;continue;}
                    _=>continue
                };
                let Ok(frame)=serde_json::from_str::<HubFrame>(&text) else{continue;};
                if let HubFrame::Xfer{fields}=frame{peers.control(Value::Object(fields));continue;}
                let HubFrame::Command{task_id,tool,arguments}=frame else{continue;};
                if task_id.is_empty()||task_id.len()>128{continue;}
                if commands.len()>=16 {
                    send(&mut ws,failure(&task_id,"device busy")).await?;
                    continue;
                }
                let run=run.clone();
                let tx=tx.clone();
                commands.spawn(async move{
                    let msg=run.command(task_id,tool,Value::Object(arguments)).await;
                    let _=tx.send(msg).await;
                });
            }
        }
    }
    Ok(())
}

async fn supervise(app: &App, once: bool, web: bool) -> Result<()> {
    let mut updates = app.config.subscribe();
    loop {
        let cfg = updates.borrow_and_update().clone();
        app.lan_error.write().clear();
        if !cfg.configured() && cfg.lan_mode() != "lan" {
            app.set("unconfigured", "请在本机填写配对信息");
            ensure!(web, "--no-web 需要已配对的设备配置");
            if once {
                return Ok(());
            }
            tokio::select! {_=app.stop.cancelled()=>return Ok(()),_=updates.changed()=>continue}
        }
        let runtime = tokio::task::spawn_blocking(move || Runtime::new(cfg)).await?;
        let runtime = match runtime {
            Ok(run) => Arc::new(run),
            Err(e) if web && !once => {
                app.set("offline", "无法加载配置，请检查允许目录");
                eprintln!("[device] {e}");
                tokio::select! {_=app.stop.cancelled()=>return Ok(()),_=updates.changed()=>continue}
            }
            Err(e) => return Err(e),
        };
        let mut listeners = JoinSet::new();
        if runtime.cfg.lan_mode() != "hub" {
            match lan::Service::open(&app.path, &runtime.cfg) {
                Ok(service) => {
                    *app.lan.write() = Some(service.clone());
                    listeners.spawn(service.listen(runtime.clone()));
                }
                Err(e) => {
                    if !web && runtime.cfg.lan_mode() == "lan" {
                        return Err(e);
                    }
                    *app.lan_error.write() = e.to_string();
                    eprintln!("[device] 局域网服务启动失败 {e}");
                }
            }
        }
        let mut backoff = 1;
        loop {
            if runtime.cfg.lan_mode() == "lan" {
                if app.lan.read().is_some() {
                    app.set("lan", "");
                } else {
                    app.set("offline", "局域网服务启动失败");
                }
                tokio::select! { _=app.stop.cancelled()=>break, _=updates.changed()=>break }
            }
            app.set("connecting", "");
            let result = tokio::select! {
                _=app.stop.cancelled()=>break,
                _=updates.changed()=>break,
                r=connected(app,&runtime)=>r
            };
            let previous = app.status.read().0;
            if previous == "online" {
                backoff = 1;
            }
            if previous == "auth_failed" {
                backoff = 10;
            } else {
                app.set("offline", "连接已断开");
                if result.is_err() {
                    eprintln!("[device] 无法连接 Hub 或连接中断");
                }
            }
            if once {
                break;
            }
            tokio::select! {
                _=app.stop.cancelled()=>break,
                _=updates.changed()=>break,
                _=sleep(Duration::from_secs(backoff))=>{}
            }
            backoff = (backoff * 2).min(30);
        }
        app.lan.write().take();
        listeners.shutdown().await;
        runtime.executor.shutdown().await;
        if app.stop.is_cancelled() || once {
            return Ok(());
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    tools::init().context("无法准备内置脚本环境")?;
    if args.runtime_check || args.prepare_runtime {
        let bundle = tools::get().context("此构建不含内置环境")?;
        let result = if args.runtime_check {
            bundle.check().await?
        } else {
            bundle.versions.clone()
        };
        println!("{result}");
        return Ok(());
    }
    // Use rustls' default client handshake for the shared HTTPS/WSS
    // endpoint. Quinn also enables ring, so provider selection must be explicit.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("TLS provider already selected"))?;
    let path = std::path::absolute(match args.config {
        Some(path) => path,
        None => config::default_path()?,
    })?;
    let cfg = Config::load(&path)?;
    let app = Arc::new(Device {
        lan: Default::default(),
        lan_error: Default::default(),
        path,
        config: watch::channel(Arc::new(cfg)).0,
        status: RwLock::new(("unconfigured", "", info::timestamp())),
        sampler: Default::default(),
        stop: CancellationToken::new(),
    });
    let web = !args.no_web && args.web_port != -1;
    let browser = !args.no_browser
        && (args.open_browser || std::env::var_os("TEAM_WORKERS_NO_BROWSER").is_none());
    let server = if web {
        Some(web::start(&app, args.web_port as u16, browser).await?)
    } else {
        None
    };
    let stop = app.stop.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate()).expect("SIGTERM");
            tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        stop.cancel();
    });
    let result = supervise(&app, args.once, web).await;
    app.stop.cancel();
    if let Some(task) = server {
        let _ = timeout(Duration::from_secs(2), task).await;
    }
    result
}
