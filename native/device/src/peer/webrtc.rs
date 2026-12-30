//! Negotiated, reliable WebRTC data channels for peers without QUIC.
use super::{Job, Token, ice, link::Link};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;
use webrtc::{
    api::{APIBuilder, setting_engine::SettingEngine},
    data_channel::{
        RTCDataChannel, data_channel_init::RTCDataChannelInit,
        data_channel_state::RTCDataChannelState,
    },
    ice::{candidate::CandidateType, mdns::MulticastDnsMode, network_type::NetworkType},
    ice_transport::ice_server::RTCIceServer,
    peer_connection::{
        RTCPeerConnection, configuration::RTCConfiguration,
        peer_connection_state::RTCPeerConnectionState,
        sdp::session_description::RTCSessionDescription,
    },
    stats::StatsReportType,
};

const MAX_MESSAGE: usize = (1 << 20) + 8192;
const FRAGMENT: usize = 48 * 1024;
const MAX_PENDING: usize = 256;
const HIGH_WATER: usize = 1 << 20;

fn description(msg: &Value, kind: &str) -> Result<RTCSessionDescription> {
    ensure!(msg["type"] == kind, "unexpected peer signal");
    let raw = msg["sdp"]
        .as_str()
        .filter(|s| s.is_ascii() && s.len() <= 32768)
        .context("invalid SDP")?;
    let mut media = raw.lines().filter(|s| s.starts_with("m="));
    ensure!(
        media
            .next()
            .is_some_and(|m| m.starts_with("m=application "))
            && media.next().is_none(),
        "expected single data channel"
    );
    let candidates = raw
        .lines()
        .filter(|s| s.starts_with("a=candidate:"))
        .collect::<Vec<_>>();
    ensure!(
        (1..=64).contains(&candidates.len()),
        "invalid candidate count"
    );
    for line in candidates {
        ice::check_candidate(line, false)?;
    }
    Ok(if kind == "offer" {
        RTCSessionDescription::offer(raw.into())?
    } else {
        RTCSessionDescription::answer(raw.into())?
    })
}

struct Peer(Arc<RTCPeerConnection>);
impl Drop for Peer {
    fn drop(&mut self) {
        let pc = self.0.clone();
        tokio::spawn(async move {
            let _ = pc.close().await;
        });
    }
}

struct Rtc {
    peer: Peer,
    channels: Vec<Arc<RTCDataChannel>>,
    inbox: mpsc::Receiver<Bytes>,
    closed: CancellationToken,
    writable: Arc<Notify>,
    token: Option<Token>,
    sending: u64,
    receiving: u64,
    pending: BTreeMap<u64, Bytes>,
    route: &'static str,
    rtt: Option<u64>,
}

async fn path_stats(pc: &RTCPeerConnection) -> Option<(&'static str, u64)> {
    let stats = pc.get_stats().await.reports;
    for stat in stats.values() {
        if let StatsReportType::CandidatePair(pair) = stat
            && pair.nominated
            && let Some(StatsReportType::LocalCandidate(local)) =
                stats.get(&pair.local_candidate_id)
            && let Some(StatsReportType::RemoteCandidate(remote)) =
                stats.get(&pair.remote_candidate_id)
        {
            let route = ice::route(
                local.ip.parse().ok()?,
                remote.ip.parse().ok()?,
                remote.candidate_type == CandidateType::Host,
            );
            return Some((route, (pair.current_round_trip_time * 1000.).round() as u64));
        }
    }
    None
}

pub async fn connect(job: &Job, signals: &mut mpsc::Receiver<Value>) -> Result<Box<dyn Link>> {
    let v2 = job.args.protocol == 2;
    let streams = job.args.streams.unwrap_or(1);
    ensure!(
        (1..=if v2 { 4 } else { 1 }).contains(&streams),
        "invalid stream count"
    );
    let mut settings = SettingEngine::default();
    settings.set_ice_multicast_dns_mode(MulticastDnsMode::Disabled);
    settings.set_network_types(vec![NetworkType::Udp4, NetworkType::Udp6]);
    let api = APIBuilder::new().with_setting_engine(settings).build();
    let servers = job
        .stun
        .iter()
        .map(|url| RTCIceServer {
            urls: vec![url.clone()],
            ..Default::default()
        })
        .collect();
    let peer = Peer(Arc::new(
        api.new_peer_connection(RTCConfiguration {
            ice_servers: servers,
            ..Default::default()
        })
        .await?,
    ));
    let pc = &peer.0;
    let closed = CancellationToken::new();
    let fail = closed.clone();
    pc.on_peer_connection_state_change(Box::new(move |state| {
        if matches!(
            state,
            RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed
        ) {
            fail.cancel();
        }
        Box::pin(async {})
    }));
    let opened = Arc::new(Notify::new());
    let writable = Arc::new(Notify::new());
    let mut channels = Vec::new();
    let (tx, inbox) = mpsc::channel(MAX_PENDING);
    for i in 0..streams {
        let channel = pc
            .create_data_channel(
                if v2 { "file-v2" } else { "file-v1" },
                Some(RTCDataChannelInit {
                    ordered: Some(true),
                    negotiated: Some(i),
                    ..Default::default()
                }),
            )
            .await?;
        let ready = opened.clone();
        channel.on_open(Box::new(move || {
            ready.notify_one();
            Box::pin(async {})
        }));
        let fail = closed.clone();
        channel.on_close(Box::new(move || {
            fail.cancel();
            Box::pin(async {})
        }));
        let fail = closed.clone();
        let send = tx.clone();
        channel.on_message(Box::new(move |message| {
            if message.is_string
                || message.data.len() > FRAGMENT + 28
                || send.try_send(message.data).is_err()
            {
                fail.cancel();
            }
            Box::pin(async {})
        }));
        channel
            .set_buffered_amount_low_threshold(HIGH_WATER / (streams as usize * 2))
            .await;
        let drain = writable.clone();
        channel
            .on_buffered_amount_low(Box::new(move || {
                drain.notify_one();
                Box::pin(async {})
            }))
            .await;
        channels.push(channel);
    }

    let local = if job.source {
        pc.create_offer(None).await?
    } else {
        let signal = signals.recv().await.context("missing offer")?;
        pc.set_remote_description(description(&signal, "offer")?)
            .await?;
        pc.create_answer(None).await?
    };
    let mut complete = pc.gathering_complete_promise().await;
    pc.set_local_description(local).await?;
    let _ = complete.recv().await;
    let local = pc.local_description().await.context("missing local SDP")?;
    let signal = json!({"type":if job.source{"offer"}else{"answer"},"sdp":local.sdp});
    job.signal(signal).await?;
    if job.source {
        let signal = signals.recv().await.context("missing answer")?;
        pc.set_remote_description(description(&signal, "answer")?)
            .await?;
    }
    while !channels
        .iter()
        .all(|c| c.ready_state() == RTCDataChannelState::Open)
    {
        tokio::select! {
            _=closed.cancelled()=>anyhow::bail!("data channel closed"),
            _=opened.notified()=>{},
        }
    }
    let stats = path_stats(pc).await;
    Ok(Box::new(Rtc {
        peer,
        channels,
        inbox,
        closed,
        writable,
        token: v2.then_some(job.token),
        sending: 0,
        receiving: 0,
        pending: BTreeMap::new(),
        route: stats.map_or("p2p", |s| s.0),
        rtt: stats.map(|s| s.1),
    }))
}

impl Rtc {
    async fn next_fragment(&mut self) -> Result<Bytes> {
        loop {
            if let Some(frame) = self.pending.remove(&self.receiving) {
                self.receiving += 1;
                return Ok(frame);
            }
            let mut frame = tokio::select! {
                _=self.closed.cancelled()=>anyhow::bail!("channel closed"),
                data=self.inbox.recv()=>data.context("channel closed")?,
            };
            let seq = if let Some(token) = self.token {
                ensure!(frame.len() >= 28, "truncated fragment");
                if frame[..16] != token {
                    continue;
                }
                frame.advance(16);
                frame.get_u64()
            } else {
                self.receiving
            };
            ensure!(
                (4..=FRAGMENT + 4).contains(&frame.len())
                    && seq >= self.receiving
                    && seq - self.receiving < 1024
                    && self.pending.len() < MAX_PENDING
                    && self.pending.insert(seq, frame).is_none(),
                "invalid peer fragment"
            );
        }
    }
}

#[async_trait]
impl Link for Rtc {
    async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        ensure!(
            (1..=MAX_MESSAGE).contains(&data.len()),
            "invalid peer message"
        );
        let mut remaining = data.len();
        for chunk in data.chunks(FRAGMENT) {
            let channel = &self.channels[self.sending as usize % self.channels.len()];
            while channel.buffered_amount().await >= HIGH_WATER / self.channels.len() {
                tokio::select! {
                    _=self.closed.cancelled()=>anyhow::bail!("channel closed"),
                    _=self.writable.notified()=>{},
                }
            }
            let mut packet = Vec::with_capacity(chunk.len() + 28);
            if let Some(token) = self.token {
                packet.extend_from_slice(&token);
                packet.extend_from_slice(&self.sending.to_be_bytes());
            }
            packet.extend_from_slice(&(remaining as u32).to_be_bytes());
            packet.extend_from_slice(chunk);
            channel.send(&packet.into()).await?;
            self.sending += 1;
            remaining -= chunk.len();
        }
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut message = Vec::new();
        let mut expected = None;
        loop {
            let mut part = self.next_fragment().await?;
            let remaining = part.get_u32() as usize;
            ensure!(
                (1..=MAX_MESSAGE).contains(&remaining)
                    && expected.is_none_or(|n| remaining == n)
                    && part.len() == FRAGMENT.min(remaining),
                "invalid fragment size"
            );
            message.extend_from_slice(&part);
            if part.len() == remaining {
                return Ok(message);
            }
            expected = Some(remaining - part.len());
        }
    }
    fn route(&self) -> &'static str {
        self.route
    }
    fn sample(&self) -> Value {
        json!({"streams":self.channels.len(),"rtt_ms":self.rtt})
    }
    fn activate(&mut self, token: Token) -> bool {
        if self.token.is_none()
            || self.closed.is_cancelled()
            || self.peer.0.connection_state() != RTCPeerConnectionState::Connected
        {
            return false;
        }
        self.token = Some(token);
        self.pending.clear();
        self.sending = 0;
        self.receiving = 0;
        while self.inbox.try_recv().is_ok() {}
        self.channels
            .iter()
            .all(|c| c.ready_state() == RTCDataChannelState::Open)
    }
}
