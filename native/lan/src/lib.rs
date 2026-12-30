//! Shared transport for owner-approved LAN sessions. Discovery is untrusted.
mod discovery;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
pub use discovery::*;
pub use quinn::{Connection, Endpoint};
use quinn::{
    TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{net::SocketAddrV4, sync::Arc, time::Duration};
use tokio::time::timeout;
use tw_protocol::{MAX_FRAME, sha256};

const NAME: &str = "device.team-workers.local";
const ALPN: &[u8] = b"team-workers-lan/1";
#[derive(Serialize, Deserialize, Clone)]
pub struct Identity {
    pub cert: String,
    key: String,
}
impl Identity {
    pub fn generate() -> Result<Self> {
        let pair = rcgen::generate_simple_self_signed(vec![NAME.into()])?;
        Ok(Self {
            cert: STANDARD.encode(pair.cert.der()),
            key: STANDARD.encode(pair.signing_key.serialize_der()),
        })
    }
    fn key(&self) -> Result<PrivatePkcs8KeyDer<'static>> {
        Ok(PrivatePkcs8KeyDer::from(STANDARD.decode(&self.key)?))
    }
}
fn der(s: &str) -> Result<CertificateDer<'static>> {
    ensure!(s.len() <= 1024, "invalid LAN certificate length");
    Ok(CertificateDer::from(STANDARD.decode(s)?))
}
pub fn fingerprint(s: &str) -> Result<String> {
    let cert = der(s)?;
    RootCertStore::empty().add(cert.clone())?;
    Ok(sha256(cert.as_ref()))
}
pub fn peer_cert(conn: &Connection) -> Option<String> {
    let chain = conn
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    if chain.len() != 1 {
        return None;
    }
    Some(STANDARD.encode(chain.first()?))
}
/// Short authentication string compared by the owner over a separate channel.
/// Bound to this TLS connection and the proposed controller public identity.
pub fn pairing_code(conn: &Connection, cert: &str) -> Result<String> {
    let mut bytes = [0; 8];
    conn.export_keying_material(
        &mut bytes,
        b"EXPORTER-team-workers-pair-v1",
        der(cert)?.as_ref(),
    )
    .map_err(|_| anyhow::anyhow!("TLS pairing unavailable"))?;
    Ok(format!("{:08}", u64::from_be_bytes(bytes) % 100_000_000))
}
// Match the existing Quinn file transport's TLS provider.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .max_idle_timeout(Some(quinn::VarInt::from_u32(45_000).into()))
        .stream_receive_window((2u32 << 20).into())
        .receive_window((2u32 << 20).into());
    Arc::new(t)
}
pub fn server<'a>(
    me: &Identity,
    peers: impl Iterator<Item = &'a str>,
    pairing: bool,
) -> Result<quinn::ServerConfig> {
    let mut roots = RootCertStore::empty();
    for peer in peers {
        roots.add(der(peer)?)?;
    }
    // Keep the verifier non-empty before first pairing. The application also
    // requires an exact match against the currently approved leaf on each RPC.
    if roots.is_empty() {
        roots.add(der(&me.cert)?)?;
    }
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider());
    let verifier = if pairing {
        verifier.allow_unauthenticated()
    } else {
        verifier
    };
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier.build()?)
        .with_single_cert(vec![der(&me.cert)?], me.key()?.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.send_tls13_tickets = 0;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    cfg.transport_config(transport()).migration(false);
    Ok(cfg)
}

/// Only network unavailability can trigger a route change before dispatch.
pub fn unavailable(err: &anyhow::Error) -> bool {
    err.is::<tokio::time::error::Elapsed>()
        || matches!(
            err.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset)
        )
}

pub struct Session {
    _endpoint: Endpoint,
    pub conn: Connection,
}
impl Session {
    pub async fn open(address: SocketAddrV4, cert: &str, me: Option<&Identity>) -> Result<Self> {
        ensure!(
            local(*address.ip()) && address.port() > 0,
            "目标不在直连子网"
        );
        let mut roots = RootCertStore::empty();
        roots.add(der(cert)?)?;
        let tls = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots);
        let mut tls = match me {
            Some(id) => tls.with_client_auth_cert(vec![der(&id.cert)?], id.key()?.into())?,
            None => tls.with_no_client_auth(),
        };
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        cfg.transport_config(transport());
        let mut endpoint = Endpoint::client("0.0.0.0:0".parse()?)?;
        endpoint.set_default_client_config(cfg);
        let conn = timeout(
            Duration::from_millis(1500),
            endpoint.connect(address.into(), NAME)?,
        )
        .await??;
        ensure!(peer_cert(&conn).as_deref() == Some(cert), "设备证书不匹配");
        Ok(Self {
            _endpoint: endpoint,
            conn,
        })
    }
    pub async fn rpc(&self, request: &Value) -> Result<Value> {
        let body = serde_json::to_vec(request)?;
        ensure!(body.len() <= MAX_FRAME, "请求过大");
        let (mut tx, mut rx) = self.conn.open_bi().await?;
        tx.write_all(&body).await?;
        tx.finish()?;
        let raw = rx.read_to_end(MAX_FRAME + 4096).await?;
        let response: Value = serde_json::from_slice(&raw).context("无效的局域网回执")?;
        Ok(response)
    }
}
