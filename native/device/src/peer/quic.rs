//! In-process Quinn transport compatible with the original native helper.
//! ICE establishes the peer pair. Use a direct socket on a LAN and keep the
//! nominated ICE mapping for paths that cannot move to another UDP port.
use super::{
    Job, Token, ice,
    link::{Link, MAX_PACKET},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quinn::{
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use ring::hmac;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};

const ALPN: &[u8] = b"tw-file-1";

// Keep the same rustls provider as Quinn and the existing standalone helper.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window((4u32 << 20).into())
        .receive_window((4u32 << 20).into())
        .send_window(4 << 20)
        .keep_alive_interval(Some(Duration::from_secs(15)))
        .max_idle_timeout(Some(quinn::VarInt::from_u32(90_000).into()));
    Arc::new(cfg)
}

fn server() -> Result<(ServerConfig, CertificateDer<'static>)> {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = identity.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    cfg.transport_config(config());
    Ok((cfg, cert))
}
fn client(addr: SocketAddr, cert: CertificateDer<'static>) -> Result<Endpoint> {
    let mut trust = RootCertStore::empty();
    trust.add(cert)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(trust)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    cfg.transport_config(config());
    let mut endpoint = Endpoint::client(addr)?;
    endpoint.set_default_client_config(cfg);
    Ok(endpoint)
}

struct Bridge {
    _guard: ice::Guard,
    workers: JoinSet<Result<()>>,
    local: SocketAddr,
}
impl Bridge {
    async fn start(path: ice::Path, endpoint: &Endpoint) -> Result<Self> {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        socket.connect(endpoint.local_addr()?).await?;
        let local = socket.local_addr()?;
        let mut workers = JoinSet::new();
        let rx = socket.clone();
        let ice = path.connection.clone();
        workers.spawn(async move {
            let mut buffer = vec![0; 65536];
            loop {
                let n = rx.recv(&mut buffer).await?;
                ice.send(&buffer[..n]).await?;
            }
        });
        workers.spawn(async move {
            let mut buffer = vec![0; 65536];
            loop {
                let n = path.connection.recv(&mut buffer).await?;
                ensure!(n > 0, "ICE closed");
                socket.send(&buffer[..n]).await?;
            }
        });
        Ok(Self {
            _guard: path.guard,
            workers,
            local,
        })
    }
}

async fn authenticate(
    source: bool,
    token: &Token,
    cert: &[u8],
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token);
    for (sender, role) in [(true, b"source"), (false, b"target")] {
        let proof = [&role[..], cert].concat();
        if sender == source {
            send.write_all(hmac::sign(&key, &proof).as_ref()).await?;
        } else {
            let mut mac = [0; 32];
            recv.read_exact(&mut mac).await?;
            ensure!(
                hmac::verify(&key, &proof, &mac).is_ok(),
                "QUIC peer authentication failed"
            );
        }
    }
    Ok(())
}

struct Quic {
    _endpoint: Endpoint,
    conn: Connection,
    tx: SendStream,
    rx: RecvStream,
    token: Token,
    route: &'static str,
    bridge: Option<Bridge>,
}
impl Drop for Quic {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

pub async fn connect(job: &Job, signals: &mut mpsc::Receiver<Value>) -> Result<Box<dyn Link>> {
    let path = ice::negotiate(job, signals).await?;
    let route = path.route;
    let local = SocketAddr::new(path.local.ip(), 0);
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (endpoint, conn, mut tx, mut rx, cert, bridge) = if job.source {
        let message = signals.recv().await.context("missing QUIC path")?;
        ensure!(message["type"] == "quic-path", "invalid QUIC path");
        let port = u16::try_from(message["port"].as_u64().context("invalid QUIC port")?)?;
        let encoded = message["cert"]
            .as_str()
            .filter(|s| s.len() <= 4096)
            .context("missing certificate")?;
        let cert = CertificateDer::from(STANDARD.decode(encoded)?);
        let endpoint = client(if port == 0 { loopback } else { local }, cert.clone())?;
        let (dest, bridge) = if port == 0 {
            let bridge = Bridge::start(path, &endpoint).await?;
            (bridge.local, Some(bridge))
        } else {
            (SocketAddr::new(path.remote.ip(), port), None)
        };
        let conn = endpoint.connect(dest, "localhost")?.await?;
        let chain = conn
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .context("missing certificate")?;
        ensure!(chain.first() == Some(&cert), "unexpected peer certificate");
        let (tx, rx) = conn.open_bi().await?;
        (endpoint, conn, tx, rx, cert, bridge)
    } else {
        let (cfg, cert) = server()?;
        let endpoint = Endpoint::server(cfg.clone(), if path.bridge { loopback } else { local })?;
        // For older controlling peers, listen on the same port on the other
        // advertised addresses until one QUIC connection arrives.
        let mut endpoints = Vec::new();
        for ip in &path.advertised {
            let addr = SocketAddr::new(*ip, endpoint.local_addr()?.port());
            if let Ok(extra) = Endpoint::server(cfg.clone(), addr) {
                endpoints.push(extra);
            }
        }
        let (port, bridge) = if path.bridge {
            (0, Some(Bridge::start(path, &endpoint).await?))
        } else {
            (endpoint.local_addr()?.port(), None)
        };
        job.signal(json!({"type":"quic-path","port":port,"cert":STANDARD.encode(cert.as_ref())}))
            .await?;
        endpoints.push(endpoint);
        let (endpoint, conn) = {
            let mut accepts = endpoints
                .into_iter()
                .map(|ep| async move {
                    let incoming = ep.accept().await.context("listener closed")?;
                    Ok::<_, anyhow::Error>((ep, incoming.await?))
                })
                .collect::<FuturesUnordered<_>>();
            accepts.next().await.context("no listener")??
        };
        endpoint.set_server_config(None);
        let (tx, rx) = conn.accept_bi().await?;
        (endpoint, conn, tx, rx, cert, bridge)
    };
    authenticate(job.source, &job.token, cert.as_ref(), &mut tx, &mut rx).await?;
    Ok(Box::new(Quic {
        _endpoint: endpoint,
        conn,
        tx,
        rx,
        token: job.token,
        route,
        bridge,
    }))
}
#[async_trait]
impl Link for Quic {
    async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        ensure!(
            (1..=MAX_PACKET).contains(&data.len()),
            "invalid QUIC length"
        );
        let mut header = [0; 20];
        header[..16].copy_from_slice(&self.token);
        header[16..].copy_from_slice(&(data.len() as u32).to_be_bytes());
        self.tx.write_all(&header).await?;
        self.tx.write_all(&data).await?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut header = [0; 20];
        self.rx.read_exact(&mut header).await?;
        let len = u32::from_be_bytes(header[16..].try_into()?) as usize;
        ensure!(
            header[..16] == self.token && (1..=MAX_PACKET).contains(&len),
            "invalid QUIC frame"
        );
        let mut data = vec![0; len];
        self.rx.read_exact(&mut data).await?;
        Ok(data)
    }
    fn route(&self) -> &'static str {
        self.route
    }
    fn sample(&self) -> Value {
        let stats = self.conn.stats();
        json!({"quic_path":if self.bridge.is_some(){"ice"}else{"native"},"streams":1,
            "rtt_ms":self.conn.rtt().as_millis(),"packets":stats.path.sent_packets,"retransmits":stats.path.lost_packets})
    }
    fn activate(&mut self, token: Token) -> bool {
        self.token = token;
        self.conn.close_reason().is_none()
            && self
                .bridge
                .as_mut()
                .is_none_or(|b| b.workers.try_join_next().is_none())
    }
}
