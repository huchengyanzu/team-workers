use super::{Service, decode, save};
use crate::{
    App,
    api::{Error, field},
    ws::Device,
};
use axum::extract::ws::Message;
use bytes::Bytes;
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tw_protocol::{epoch, random_bytes, stun_url};

pub(super) type Events = mpsc::Receiver<(bool, Value)>;

pub(super) struct Idle {
    pair: String,
    token: String,
    since: Instant,
}

pub(super) struct Attempt {
    pub id: String,
    pub nonce: String,
    pub stop: CancellationToken,
    source: Option<Arc<Device>>,
    target: Arc<Device>,
    tx: mpsc::Sender<(bool, Value)>,
    mode: &'static str,
    transport: &'static str,
    v2: bool,
    pair: String,
    pool_key: String,
    reuse: Option<String>,
    bytes: AtomicU64,
    overflow: CancellationToken,
}

fn nonce() -> String {
    hex::encode(random_bytes::<16>())
}

impl Service {
    pub fn binary(&self, dev: &Arc<Device>, data: Bytes) {
        if data.len() < 32 || data.len() > 768 * 1024 {
            return;
        }
        let Some(a) = self.attempts.read().get(&hex::encode(&data[..16])).cloned() else {
            return;
        };
        if a.mode != "relay" || a.stop.is_cancelled() {
            return;
        }
        let Some(peer) = a.other(dev) else { return };
        let n = data.len() as u64;
        if peer.wire.try_send(Message::Binary(data)).is_ok() {
            a.bytes.fetch_add(n, Ordering::Relaxed);
        } else {
            a.overflow.cancel();
        }
    }
    pub fn control(&self, dev: &Arc<Device>, msg: Value) {
        let Some(a) = self.attempts.read().get(field(&msg, "attempt")).cloned() else {
            return;
        };
        if !a.includes(dev) || a.stop.is_cancelled() {
            return;
        }
        if a.tx.try_send((Arc::ptr_eq(&a.target, dev), msg)).is_err() {
            a.overflow.cancel();
        }
    }
}

enum End {
    Completed,
    Interrupted(String),
    Failed(String),
    Paused(String),
    Stopped,
}

impl Attempt {
    pub fn includes(&self, dev: &Arc<Device>) -> bool {
        Arc::ptr_eq(&self.target, dev) || self.source.as_ref().is_some_and(|d| Arc::ptr_eq(d, dev))
    }
    fn other(&self, dev: &Arc<Device>) -> Option<&Device> {
        if Arc::ptr_eq(&self.target, dev) {
            self.source.as_deref()
        } else if self.source.as_ref().is_some_and(|s| Arc::ptr_eq(s, dev)) {
            Some(&self.target)
        } else {
            None
        }
    }
    pub fn create(
        app: &App,
        j: &mut Value,
        target: Arc<Device>,
        source: Option<Arc<Device>>,
        cleanup: bool,
    ) -> Result<(Attempt, Events), &'static str> {
        let all = |key: &str, v: Value| {
            std::iter::once(&target)
                .chain(source.iter())
                .all(|d| d.info()[key] == v)
        };
        let v2 = all("file_protocol", json!(2));
        let mode = if cleanup {
            "cleanup"
        } else if source.is_none() {
            "local"
        } else if j["requested_route"] == "relay" || j["_relay"] == true {
            "relay"
        } else if all("file_p2p", json!(true)) {
            "direct"
        } else if j["requested_route"] == "direct" {
            return Err("P2P unavailable");
        } else {
            j["diagnostics"] = json!({"reason":"unavailable"});
            "relay"
        };
        let transport = if v2 && all("file_quic", json!(1)) && j["_webrtc"].is_null() {
            "quic"
        } else {
            "webrtc"
        };
        let mut pair = nonce();
        let mut reuse = None;
        let mut pool_key = String::new();
        if mode == "direct" {
            let src = source.as_ref().unwrap();
            pool_key = format!("{}:{}:{transport}", src.generation, target.generation);
            let mut idle = app.transfers.idle.write();
            idle.retain(|_, v| v.since.elapsed() < Duration::from_secs(90));
            if v2 && let Some(saved) = idle.remove(&pool_key) {
                pair = saved.pair;
                reuse = Some(saved.token);
            }
            j["diagnostics"] = json!({"transport":transport,"streams":1,"reused":false});
            if !j["_webrtc"].is_null() {
                j["diagnostics"]["quic_failure"] = j["_webrtc"].clone();
            }
        }
        let nonce = nonce();
        let (tx, rx) = mpsc::channel(32);
        if !cleanup {
            j["state"] = json!("running");
            j["error"] = json!("");
            j["route"] = json!(mode);
            j["attempts"] = json!(j["attempts"].as_u64().unwrap_or(0) + 1);
            j["speed_bps"] = json!(0);
            j["_started"] = json!(true);
            for k in [
                "wire_bytes",
                "delta_bytes",
                "batches",
                "chunk_size",
                "window",
            ] {
                j.as_object_mut().unwrap().remove(k);
            }
        }
        // No signalling values in SQLite. The attempt id exists only in memory.
        Ok((
            Self {
                id: field(j, "id").to_owned(),
                nonce,
                source,
                target,
                tx,
                mode,
                transport,
                v2,
                pair,
                pool_key,
                reuse,
                bytes: AtomicU64::new(0),
                overflow: CancellationToken::new(),
                stop: CancellationToken::new(),
            },
            rx,
        ))
    }
    fn send(&self, to: &Device, op: &str, mut msg: Value) -> Result<(), ()> {
        msg["type"] = json!("xfer");
        msg["id"] = json!(self.id);
        msg["op"] = json!(op);
        msg["attempt"] = json!(self.nonce);
        to.wire
            .try_send(Message::Text(msg.to_string().into()))
            .map_err(|_| ())
    }
    fn both(&self, op: &str, msg: Value) -> bool {
        let target = self.send(&self.target, op, msg.clone()).is_ok();
        self.source
            .as_ref()
            .is_none_or(|s| self.send(s, op, msg).is_ok())
            && target
    }
    fn launch(&self, j: &Value) -> Result<(), ()> {
        let mut msg = json!({"mode":self.mode,"source":j["source"]["path"],"target":j["target"]["path"],
            "overwrite":j["overwrite"],"ack_risk":j["ack_risk"],"limit_bps":j["limit_bps"]});
        if self.v2 {
            msg["protocol"] = json!(2);
            if self.mode == "direct" {
                msg["transport"] = json!(self.transport);
                msg["streams"] = json!(1);
                msg["pair_id"] = json!(self.pair);
                msg["reuse_id"] = json!(self.reuse);
            }
        }
        if self.mode == "direct"
            && let Some(server) = stun_url("")
        {
            msg["stun_url"] = json!(server);
        }
        msg["role"] = json!("target");
        self.send(&self.target, "start", msg.clone())?;
        if let Some(source) = &self.source {
            msg["role"] = json!("source");
            self.send(source, "start", msg)?;
        }
        Ok(())
    }
    async fn persist(&self, app: &App, j: &mut Value) -> Result<bool, Error> {
        let _guard = app.transfers.changes.lock().await;
        if self.stop.is_cancelled() {
            return Ok(false);
        }
        let mut db = app.db.acquire().await?;
        let Some(raw) =
            sqlx::query_scalar::<_, String>("SELECT payload FROM transfer_jobs WHERE id=?")
                .bind(&self.id)
                .fetch_optional(&mut *db)
                .await?
        else {
            return Ok(false);
        };
        let stored = decode(raw)?;
        if self.mode != "cleanup" && stored["state"] != "running" {
            return Ok(false);
        }
        j["_temp_token_id"] = stored["_temp_token_id"].clone();
        save(&mut db, j).await?;
        Ok(true)
    }

    pub async fn run(&self, app: &App, mut j: Value, mut rx: Events) {
        let mut reused = false;
        let result = self.drive(app, &mut j, &mut rx, &mut reused).await;
        let keep = matches!(result, End::Completed)
            && self.mode == "direct"
            && self.v2
            && !self.stop.is_cancelled();
        if self.both("stop", json!({"keep":keep})) && keep {
            let token = if reused {
                self.reuse.clone().unwrap_or_else(|| self.nonce.clone())
            } else {
                self.nonce.clone()
            };
            app.transfers.idle.write().insert(
                self.pool_key.clone(),
                Idle {
                    pair: self.pair.clone(),
                    token,
                    since: Instant::now(),
                },
            );
        }
        if matches!(result, End::Stopped) {
            return;
        }
        j["speed_bps"] = json!(0);
        if self.mode == "cleanup" {
            if matches!(result, End::Completed) {
                j["cleanup_pending"] = json!(false);
                j["cleanup_error"] = json!("");
            } else {
                j["_due"] = json!(epoch() + 30.);
                j["cleanup_error"] = json!("cleanup interrupted");
            }
        } else {
            match result {
                End::Completed => {
                    j["state"] = json!("completed");
                    j["verified"] = json!(true);
                }
                End::Paused(error) => {
                    j["state"] = json!("paused");
                    j["error"] = json!(error);
                }
                End::Failed(error) => {
                    j["state"] = json!("failed");
                    j["error"] = json!(error);
                }
                End::Interrupted(error) => {
                    j["error"] = json!(error);
                    j["state"] = json!("queued");
                    let retry = j["_retry"].as_u64().unwrap_or(0);
                    if self.reuse.is_some() && j["_fresh"] != true {
                        j["_fresh"] = json!(true);
                    } else if self.mode == "direct" && self.transport == "quic" {
                        j["_webrtc"] = json!("network");
                    } else if self.mode == "direct" && j["requested_route"] == "auto" {
                        j["_relay"] = json!(true);
                        j["fallback"] = json!(error);
                    } else if retry < 3 {
                        j["_retry"] = json!(retry + 1);
                        j["_due"] = json!(epoch() + (2u32 << retry) as f64);
                    } else {
                        j["state"] = json!("failed");
                    }
                }
                End::Stopped => return,
            }
            if j["state"] == "failed" {
                j["_retain"] = json!(epoch() + 86400.);
            }
        }
        j["relay_bytes"] =
            json!(j["relay_bytes"].as_u64().unwrap_or(0) + self.bytes.swap(0, Ordering::Relaxed));
        if self.persist(app, &mut j).await.is_err() {
            eprintln!("transfer persistence failed");
        }
    }

    async fn drive(&self, app: &App, j: &mut Value, rx: &mut Events, reused: &mut bool) -> End {
        if self.stop.is_cancelled() {
            return End::Stopped;
        }
        if self.launch(j).is_err() {
            return End::Interrupted("start interrupted".into());
        }
        let mut ready = [false, self.source.is_none()];
        let mut reserved = [false; 2];
        let mut signals = [false; 2];
        let mut path_sent = false;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        let mut last = Instant::now();
        let mut handshake = None::<Instant>;
        let mut data_start = None::<Instant>;
        loop {
            let (target, msg) = tokio::select! {
                _=app.shutdown.cancelled()=>return End::Stopped,
                _=self.stop.cancelled()=>return End::Stopped,
                _=self.overflow.cancelled()=>return End::Interrupted("relay queue overflow".into()),
                _=tick.tick()=>{
                    if !self.target.live()||self.source.as_ref().is_some_and(|s|!s.live())||last.elapsed().as_secs()>120{
                        return End::Interrupted("connection lost or timed out".into());
                    }
                    continue;
                }
                Some(event)=rx.recv()=>event
            };
            last = Instant::now();
            let op = field(&msg, "op");
            if self.mode == "cleanup" {
                match op {
                    "clean" => return End::Completed,
                    "error" => return End::Interrupted("cleanup failed".into()),
                    _ => continue,
                }
            }
            let idx = usize::from(!target);
            match op {
                "ready" if !ready[idx] => {
                    ready[idx] = true;
                    reserved[idx] = msg["reserved"] == true;
                    if ready == [true, true] {
                        *reused = self.reuse.is_some() && reserved == [true, true];
                        if self.mode == "direct" {
                            handshake = Some(Instant::now());
                            j["diagnostics"]["reused"] = json!(*reused);
                        }
                        if !self.both("go", json!({"reuse":*reused})) {
                            return End::Interrupted("connection lost".into());
                        }
                    }
                }
                "signal" if self.source.is_some() && msg["signal"].is_object() => {
                    let size = msg["signal"].to_string().len();
                    if self.mode == "direct"
                        && self.transport == "quic"
                        && target
                        && signals == [true, true]
                        && !path_sent
                        && msg["signal"]["type"] == "quic-path"
                        && size <= 4096
                    {
                        path_sent = true;
                    } else if signals[idx] || size > 40000 {
                        return End::Interrupted("invalid signal".into());
                    } else {
                        signals[idx] = true;
                        if self.mode == "direct" {
                            let role = if target { "target" } else { "source" };
                            j["diagnostics"][role] = candidate_stats(&msg);
                        }
                    }
                    let other = if target {
                        self.source.as_ref().unwrap()
                    } else {
                        &self.target
                    };
                    if self
                        .send(other, "signal", json!({"signal":msg["signal"]}))
                        .is_err()
                    {
                        return End::Interrupted("signal interrupted".into());
                    }
                }
                "connected" if self.mode == "direct" => {
                    if let Some(start) = handshake.take() {
                        j["diagnostics"]["handshake_ms"] = json!(start.elapsed().as_millis());
                    }
                    if matches!(field(&msg, "quic_path"), "ice" | "native") {
                        j["diagnostics"]["quic_path"] = msg["quic_path"].clone();
                    }
                    if msg["rtt_ms"].as_u64().is_some_and(|n| n <= 60000) {
                        j["diagnostics"]["rtt_ms"] = msg["rtt_ms"].clone();
                    }
                }
                "error" => {
                    let reason = field(&msg, "error").chars().take(350).collect::<String>();
                    return if msg["network"] == true {
                        End::Interrupted(reason)
                    } else if msg["space"] == true {
                        End::Paused(reason)
                    } else {
                        End::Failed(reason)
                    };
                }
                "done" | "progress" if target && ready == [true, true] => {
                    let start = data_start.get_or_insert_with(Instant::now);
                    for k in [
                        "bytes",
                        "total",
                        "speed_bps",
                        "chunk_size",
                        "window",
                        "files",
                        "resumed_bytes",
                        "skipped",
                        "wire_bytes",
                        "delta_bytes",
                        "batches",
                    ] {
                        if msg[k].as_i64().is_some_and(|n| n >= 0) {
                            j[k] = msg[k].clone();
                        }
                    }
                    if self.mode == "direct"
                        && matches!(field(&msg, "route"), "p2p" | "p2p-lan" | "p2p-ipv6")
                    {
                        j["route"] = msg["route"].clone();
                    }
                    j["relay_bytes"] = json!(
                        j["relay_bytes"].as_u64().unwrap_or(0)
                            + self.bytes.swap(0, Ordering::Relaxed)
                    );
                    if op == "done" {
                        if j["bytes"] != j["total"] {
                            return End::Failed("incomplete transfer".into());
                        }
                        if self.mode == "direct" {
                            j["diagnostics"]["data_ms"] = json!(start.elapsed().as_millis());
                            for key in ["rtt_ms", "first_payload_ms", "packets", "retransmits"] {
                                if msg["sample"][key].is_u64() {
                                    j["diagnostics"][key] = msg["sample"][key].clone();
                                }
                            }
                            if let Some(bytes) = j["wire_bytes"]
                                .as_u64()
                                .filter(|n| *n >= 262144 && j["limit_bps"] == 0)
                            {
                                j["diagnostics"]["goodput_bps"] =
                                    json!((bytes as f64 / start.elapsed().as_secs_f64()) as u64);
                            }
                        }
                        return End::Completed;
                    }
                    if !matches!(self.persist(app, j).await, Ok(true)) {
                        return End::Stopped;
                    }
                }
                _ => {}
            }
        }
    }
}

fn candidate_stats(msg: &Value) -> Value {
    let mut stats = json!({"host4":0,"global6":0,"local6":0,"srflx":0,"stun":if msg["stun"]=="configured"{"configured"}else{"off"},"mapping":"unknown"});
    for line in field(&msg["signal"], "sdp")
        .lines()
        .filter(|l| l.starts_with("a=candidate:"))
        .take(64)
    {
        let c: Vec<_> = line.split_whitespace().collect();
        if c.len() < 8 || !c[2].eq_ignore_ascii_case("udp") {
            continue;
        }
        let key = match (c[7], c[4].parse::<std::net::IpAddr>()) {
            ("host", Ok(std::net::IpAddr::V4(_))) => "host4",
            ("host", Ok(std::net::IpAddr::V6(v)))
                if v.is_unique_local() || v.is_unicast_link_local() || v.is_loopback() =>
            {
                "local6"
            }
            ("host", Ok(std::net::IpAddr::V6(_))) => "global6",
            ("srflx", Ok(_)) => "srflx",
            _ => continue,
        };
        stats[key] = json!(stats[key].as_u64().unwrap_or(0) + 1);
    }
    stats
}
