//! Per-WebSocket transfer jobs. An attempt can only consume frames delivered on
//! the socket that started it. Closing the socket also drops its idle links.
mod disk;
mod ice;
mod link;
mod quic;
mod receive;
mod send;
mod webrtc;

use crate::files::Files;
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use link::{Link, Network, Pipe, Relay};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::{AbortHandle, JoinSet},
    time::timeout,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

type Token = [u8; 16];
pub fn quic_enabled() -> bool {
    !matches!(
        std::env::var("TW_QUIC")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "0" | "off" | "false"
    )
}
type Pool = Arc<Mutex<HashMap<(String, String), (Instant, Box<dyn Link>)>>>;

#[derive(Deserialize)]
struct Args {
    id: String,
    mode: String,
    role: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    ack_risk: bool,
    #[serde(default)]
    limit_bps: u64,
    #[serde(default)]
    protocol: u8,
    #[serde(default)]
    transport: String,
    streams: Option<u16>,
    #[serde(default)]
    pair_id: String,
    reuse_id: Option<String>,
    #[serde(default)]
    stun_url: String,
}

struct Job {
    started: Instant,
    policy: Option<Arc<crate::policy::Policy>>,
    files: Arc<Files>,
    ws: mpsc::Sender<Message>,
    token: Token,
    source: bool,
    args: Arc<Args>,
    stun: Option<String>,
    cancelled: CancellationToken,
}

struct Inbox {
    go: oneshot::Receiver<bool>,
    signals: mpsc::Receiver<Value>,
    frames: mpsc::Receiver<Bytes>,
}

impl Job {
    async fn report(&self, op: &str, mut data: Value) -> Result<()> {
        data["type"] = json!("xfer");
        data["op"] = json!(op);
        data["attempt"] = json!(hex::encode(self.token));
        self.ws
            .send(Message::Text(data.to_string().into()))
            .await
            .map_err(|_| anyhow::anyhow!("connection closed"))
    }
    async fn signal(&self, data: Value) -> Result<()> {
        self.report(
            "signal",
            json!({"signal":data,"stun":if self.stun.is_some(){"configured"}else{"off"}}),
        )
        .await
    }
    async fn alive(&self) -> Result<()> {
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            self.report("alive", json!({})).await?;
        }
    }
    async fn perform(
        &self,
        mut input: Inbox,
        link: &mut Option<Box<dyn Link>>,
        reuse: &mut bool,
    ) -> Result<()> {
        let args = &self.args;
        if let Some(policy) = &self.policy {
            tokio::task::block_in_place(|| -> Result<()> {
                if self.source || args.mode == "local" {
                    policy.transfer(&args.id, &args.source, true, args.ack_risk)?;
                }
                if !self.source || matches!(args.mode.as_str(), "local" | "cleanup") {
                    policy.transfer(&args.id, &args.target, false, args.ack_risk)?;
                }
                Ok(())
            })?;
        }
        if args.mode == "cleanup" {
            let target = disk::root(&self.files, &args.target)?;
            tokio::task::block_in_place(|| disk::clean(&args.id, &target))?;
            return self.report("clean", json!({})).await;
        }
        ensure!(
            matches!(args.role.as_str(), "source" | "target"),
            "invalid role"
        );
        ensure!(args.protocol <= 2, "unsupported transfer protocol");
        self.report("ready", json!({"reserved":link.is_some()}))
            .await?;
        *reuse = timeout(Duration::from_secs(30), input.go)
            .await
            .context(Network("transfer start timeout"))??;
        if args.mode == "local" {
            let a = disk::root(&self.files, &args.source)?;
            let b = disk::root(&self.files, &args.target)?;
            ensure!(
                !a.absolute.starts_with(&b.absolute) && !b.absolute.starts_with(&a.absolute),
                "source and destination overlap"
            );
            let (mut src, mut dst) = link::local();
            let mut sender = Pipe::new(src.as_mut());
            let mut receiver = Pipe::new(dst.as_mut());
            tokio::try_join!(
                send::source(self, &mut sender),
                receive::target(self, &mut receiver)
            )?;
            return Ok(());
        }
        if !*reuse {
            drop(link.take());
            *link = Some(match args.mode.as_str() {
                "relay" => Box::new(
                    timeout(
                        Duration::from_secs(15),
                        Relay::connect(self, &mut input.signals, input.frames),
                    )
                    .await
                    .context(Network("relay setup timeout"))?
                    .context(Network("relay connection failed"))?,
                ),
                "direct" if args.protocol == 2 && args.transport == "quic" && quic_enabled() => {
                    timeout(
                        Duration::from_secs(8),
                        quic::connect(self, &mut input.signals),
                    )
                    .await
                    .context(Network("QUIC setup timeout"))?
                    .context(Network("QUIC connection failed"))?
                }
                "direct" if args.transport != "quic" => timeout(
                    Duration::from_secs(8),
                    webrtc::connect(self, &mut input.signals),
                )
                .await
                .context(Network("WebRTC setup timeout"))?
                .context(Network("WebRTC connection failed"))?,
                "direct" => return Err(Network("direct transport unavailable").into()),
                _ => anyhow::bail!("unknown transport"),
            });
        }
        let link = link
            .as_deref_mut()
            .context(Network("reserved connection expired"))?;
        if args.mode == "direct" {
            self.report("connected", link.sample()).await?;
        }
        let mut pipe = Pipe::new(link);
        if self.source {
            send::source(self, &mut pipe).await?;
        } else {
            receive::target(self, &mut pipe).await?;
        }
        // Retain both ends until the Hub sees the destination's verified completion.
        tokio::time::sleep(Duration::from_secs(45)).await;
        Ok(())
    }
    async fn run(self, pool: Pool, input: Inbox, stop: oneshot::Receiver<bool>) {
        let paired =
            self.args.mode == "direct" && self.args.protocol == 2 && !self.args.pair_id.is_empty();
        let pair = self.args.pair_id.clone();
        let mut link = None;
        if paired && let Some(key) = &self.args.reuse_id {
            let entry = pool.lock().remove(&(pair.clone(), key.clone()));
            if let Some((since, mut candidate)) = entry
                && since.elapsed() < Duration::from_secs(90)
                && candidate.activate(self.token)
            {
                link = Some(candidate);
            }
        }
        let mut reuse = false;
        let result = tokio::select! {
            biased;
            keep=stop=>Ok(keep.unwrap_or_default()),
            res=self.perform(input,&mut link,&mut reuse)=>res.map(|_|false),
            res=self.alive()=>res.map(|_|false),
        };
        self.cancelled.cancel();
        match result {
            Err(e) => {
                let network = e.is::<Network>();
                let space = e
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::StorageFull);
                let reason = e.to_string().chars().take(350).collect::<String>();
                let _ = self
                    .report(
                        "error",
                        json!({"error":reason,"network":network,"space":space}),
                    )
                    .await;
            }
            Ok(true) if paired => {
                if let Some(link) = link {
                    let key = if reuse {
                        self.args.reuse_id.clone().unwrap_or_default()
                    } else {
                        hex::encode(self.token)
                    };
                    let mut pool = pool.lock();
                    if pool.len() < 4 {
                        pool.insert((pair, key), (Instant::now(), link));
                    }
                }
            }
            _ => {}
        }
    }
}

struct Active {
    go: Option<oneshot::Sender<bool>>,
    signals: mpsc::Sender<Value>,
    frames: mpsc::Sender<Bytes>,
    stop: oneshot::Sender<bool>,
    handle: AbortHandle,
    relay: bool,
    cancelled: CancellationToken,
}

pub struct Endpoint {
    policy: Option<Arc<crate::policy::Policy>>,
    files: Arc<Files>,
    ws: mpsc::Sender<Message>,
    pool: Pool,
    jobs: HashMap<Token, Active>,
    tasks: JoinSet<()>,
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        for active in self.jobs.values() {
            active.cancelled.cancel();
        }
    }
}
impl Endpoint {
    pub fn new(
        files: Arc<Files>,
        ws: mpsc::Sender<Message>,
        policy: Option<Arc<crate::policy::Policy>>,
    ) -> Self {
        Self {
            policy,
            files,
            ws,
            pool: Default::default(),
            jobs: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }
    pub fn reap(&mut self) {
        while self.tasks.try_join_next().is_some() {}
        self.jobs.retain(|_, active| !active.handle.is_finished());
        self.pool
            .lock()
            .retain(|_, (since, _)| since.elapsed() < Duration::from_secs(90));
    }
    fn reject(&self, token: Token, message: &str, network: bool) {
        let body = json!({"type":"xfer","op":"error","attempt":hex::encode(token),"error":message,"network":network});
        let _ = self.ws.try_send(Message::Text(body.to_string().into()));
    }
    pub fn binary(&mut self, data: Bytes) {
        if !(32..=768 * 1024).contains(&data.len()) {
            return;
        }
        let mut token = [0; 16];
        token.copy_from_slice(&data[..16]);
        if let Some(job) = self.jobs.get(&token)
            && job.relay
            && job.frames.try_send(data.slice(16..)).is_err()
        {
            self.stop(token, false);
            self.reject(token, "relay queue overflow", true);
        }
    }
    fn stop(&mut self, token: Token, keep: bool) {
        if let Some(job) = self.jobs.remove(&token) {
            job.cancelled.cancel();
            let _ = job.stop.send(keep);
        }
    }
    pub fn control(&mut self, mut msg: Value) {
        let mut token = [0; 16];
        if hex::decode_to_slice(msg["attempt"].as_str().unwrap_or_default(), &mut token).is_err() {
            return;
        }
        match msg["op"].as_str() {
            Some("start") => {
                self.reap();
                if self.jobs.contains_key(&token) {
                    return;
                }
                if self.jobs.len() >= 4 {
                    self.reject(token, "device busy", true);
                    return;
                }
                let Ok(args) = serde_json::from_value::<Args>(msg) else {
                    self.reject(token, "invalid transfer request", false);
                    return;
                };
                let (go, ready) = oneshot::channel();
                let (stop, end) = oneshot::channel();
                let (signals, signal_rx) = mpsc::channel(8);
                let (frames, frame_rx) = mpsc::channel(16);
                let relay = args.mode == "relay";
                let cancelled = CancellationToken::new();
                let job = Job {
                    started: Instant::now(),
                    policy: self.policy.clone(),
                    files: self.files.clone(),
                    ws: self.ws.clone(),
                    token,
                    source: args.role == "source",
                    stun: tw_protocol::stun_url(&args.stun_url),
                    args: Arc::new(args),
                    cancelled: cancelled.clone(),
                };
                let input = Inbox {
                    go: ready,
                    signals: signal_rx,
                    frames: frame_rx,
                };
                let handle = self.tasks.spawn(job.run(self.pool.clone(), input, end));
                self.jobs.insert(
                    token,
                    Active {
                        go: Some(go),
                        signals,
                        frames,
                        stop,
                        handle,
                        relay,
                        cancelled,
                    },
                );
            }
            Some("stop") => self.stop(token, msg["keep"] == true),
            Some("go") => {
                if let Some(start) = self.jobs.get_mut(&token).and_then(|j| j.go.take()) {
                    let _ = start.send(msg["reuse"] == true);
                }
            }
            Some("signal") => {
                if let Some(job) = self.jobs.get(&token) {
                    let _ = job.signals.try_send(msg["signal"].take());
                }
            }
            _ => {}
        }
    }
}
