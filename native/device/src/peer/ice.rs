//! Shared validation for direct file transports. Signalling accepts only UDP
//! candidates, with literal unicast addresses and no TURN or mDNS lookups.
use super::Job;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;
use webrtc::{
    ice::{
        agent::{Agent, agent_config::AgentConfig},
        candidate::{Candidate, CandidateType, candidate_base::unmarshal_candidate},
        mdns::MulticastDnsMode,
        network_type::NetworkType,
        url::Url,
    },
    util::Conn,
};

pub type Connection = Arc<dyn Conn + Send + Sync>;
pub struct Guard(Arc<Agent>);
impl Drop for Guard {
    fn drop(&mut self) {
        let agent = self.0.clone();
        tokio::spawn(async move {
            let _ = agent.close().await;
        });
    }
}

pub struct Path {
    pub guard: Guard,
    pub connection: Connection,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub bridge: bool,
    pub advertised: Vec<IpAddr>,
    pub route: &'static str,
}

pub fn check_candidate(line: &str, quic: bool) -> Result<()> {
    let mut fields = line.split_ascii_whitespace();
    let raw: Vec<_> = fields.by_ref().take(8).collect();
    ensure!(
        raw.len() == 8
            && raw[0].starts_with("a=candidate:")
            && raw[2].eq_ignore_ascii_case("udp")
            && (!quic || raw[1] == "1")
            && raw[5].parse::<u16>()? > 0
            && raw[6] == "typ"
            && matches!(raw[7], "host" | "srflx"),
        "invalid ICE candidate"
    );
    let ip: IpAddr = raw[4].parse()?;
    ensure!(
        !ip.is_multicast()
            && !ip.is_unspecified()
            && !matches!(ip,IpAddr::V4(v4) if v4.is_broadcast()),
        "invalid candidate address"
    );
    Ok(())
}

pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
    }
}
pub fn route(local: IpAddr, remote: IpAddr, host: bool) -> &'static str {
    if remote.is_ipv6() {
        "p2p-ipv6"
    } else if host && is_local(local) && is_local(remote) {
        "p2p-lan"
    } else {
        "p2p"
    }
}
fn credential(offer: &Value, name: &str) -> Result<String> {
    Ok(offer[name]
        .as_str()
        .filter(|s| (1..=256).contains(&s.len()) && s.is_ascii())
        .context("missing ICE credentials")?
        .to_owned())
}

pub async fn negotiate(job: &Job, signals: &mut mpsc::Receiver<Value>) -> Result<Path> {
    let urls = job
        .stun
        .as_deref()
        .map(Url::parse_url)
        .transpose()?
        .into_iter()
        .collect();
    let agent = Arc::new(
        Agent::new(AgentConfig {
            urls,
            network_types: vec![NetworkType::Udp4, NetworkType::Udp6],
            candidate_types: vec![CandidateType::Host, CandidateType::ServerReflexive],
            multicast_dns_mode: MulticastDnsMode::Disabled,
            is_controlling: job.source,
            ..Default::default()
        })
        .await?,
    );
    let guard = Guard(agent.clone());
    let (complete, mut gathered) = mpsc::channel(1);
    agent.on_candidate(Box::new(move |candidate| {
        if candidate.is_none() {
            let _ = complete.try_send(());
        }
        Box::pin(async {})
    }));
    agent.gather_candidates()?;
    // Host candidates are still useful when a configured STUN server is slow.
    let _ = tokio::time::timeout(Duration::from_millis(1600), gathered.recv()).await;
    let candidates = agent.get_local_candidates().await?;
    let lines = candidates
        .iter()
        .take(64)
        .map(|c| format!("a=candidate:{}", c.marshal()))
        .collect::<Vec<_>>();
    ensure!(!lines.is_empty(), "no local ICE candidates");
    let (ufrag, pwd) = agent.get_local_user_credentials().await;
    job.signal(json!({"type":"quic-1","single_nomination":true,"username":ufrag,"password":pwd,"sdp":lines.join("\r\n")}))
        .await?;
    let offer = signals.recv().await.context("missing peer offer")?;
    ensure!(offer["type"] == "quic-1", "expected QUIC offer");
    let remote_ufrag = credential(&offer, "username")?;
    let remote_pwd = credential(&offer, "password")?;
    let sdp = offer["sdp"]
        .as_str()
        .filter(|s| s.is_ascii() && s.len() <= 32768)
        .context("invalid ICE description")?;
    ensure!(
        (1..=64).contains(&sdp.lines().count()),
        "invalid candidate count"
    );
    for line in sdp.lines() {
        check_candidate(line, true)?;
        let parsed = unmarshal_candidate(&line["a=candidate:".len()..])?;
        let candidate: Arc<dyn Candidate + Send + Sync> = Arc::new(parsed);
        agent.add_remote_candidate(&candidate)?;
    }
    let (_cancel, rx) = mpsc::channel(1);
    let connection: Connection = if job.source {
        agent.dial(rx, remote_ufrag, remote_pwd).await?
    } else {
        agent.accept(rx, remote_ufrag, remote_pwd).await?
    };
    let pair = agent
        .get_selected_candidate_pair()
        .context("missing selected ICE candidate pair")?;
    let local = pair.local.addr();
    let remote = pair.remote.addr();
    let host = pair.remote.candidate_type() == CandidateType::Host;
    let bridge = !host
        || is_local(local.ip()) != is_local(remote.ip())
        || remote.is_ipv4() && !is_local(remote.ip());
    // aioice can nominate multiple pairs, then use its highest priority
    // nomination. The controlled agent here reports the first successful one.
    let advertised = if !job.source && !bridge && offer["single_nomination"] != true {
        candidates
            .iter()
            .take(64)
            .filter(|c| c.candidate_type() == CandidateType::Host)
            .map(|c| c.addr().ip())
            .filter(|ip| *ip != local.ip())
            .collect()
    } else {
        Vec::new()
    };
    Ok(Path {
        advertised,
        guard,
        connection,
        local,
        remote,
        bridge,
        route: route(local.ip(), remote.ip(), host),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_only() {
        for (ip, protocol, kind, ok) in [
            ("192.168.1.1", "UDP", "host", true),
            ("::1", "udp", "srflx", true),
            ("::", "udp", "srflx", false),
            ("example.org", "udp", "host", false),
            ("10.0.0.2", "tcp", "host", false),
            ("224.0.0.1", "udp", "host", false),
            ("10.0.0.2", "udp", "relay", false),
        ] {
            assert_eq!(
                check_candidate(
                    &format!("a=candidate:1 1 {protocol} 100 {ip} 9000 typ {kind}"),
                    true
                )
                .is_ok(),
                ok
            );
        }
    }
}
