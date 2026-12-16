// Ephemeral, authenticated QUIC file trial, restricted to IPv4 loopback.
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use ring::digest::{Context, SHA256};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use std::{
    error::Error,
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Seek, Write},
    path::PathBuf,
    sync::Arc,
    time::Instant,
};

fn config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.stream_receive_window((4u32 << 20).into())
        .receive_window((4u32 << 20).into());
    Arc::new(cfg)
}

type TrialResult = Result<(), Box<dyn Error + Send + Sync>>;

#[tokio::main]
async fn main() -> TrialResult {
    let path = PathBuf::from(std::env::args_os().nth(1).unwrap());
    let dir = path.parent().unwrap();
    let chunk: usize = std::env::args().nth(2).unwrap().parse()?;
    let mut input = File::open(&path)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .open("received")?;
    let cert = CertificateDer::from(fs::read(dir.join("cert.der"))?);
    let key = PrivatePkcs8KeyDer::from(fs::read(dir.join("key.der"))?);
    let mut trust = RootCertStore::empty();
    trust.add(cert.clone())?;
    // This loopback comparison intentionally uses Quinn's ring provider on both ends.
    // Its lack of post-quantum key exchange is immaterial to a generated test fixture.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    tls.alpn_protocols = vec![b"tw-loopback".to_vec()];
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server_cfg.transport_config(config());
    let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse()?)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(trust)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"tw-loopback".to_vec()];
    let mut client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    client_cfg.transport_config(config());
    let mut client = Endpoint::client("127.0.0.1:0".parse()?)?;
    client.set_default_client_config(client_cfg);
    let addr = server.local_addr()?;
    let accept = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await?;
        Ok::<_, quinn::ConnectionError>((server, connection))
    });
    let begin = Instant::now();
    let sender = client.connect(addr, "localhost")?.await?;
    let ready = Instant::now();
    let tx = tokio::spawn(async move {
        let (mut stream, _reply) = sender.open_bi().await?;
        let mut buf = vec![0; chunk];
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
        }
        stream.finish()?;
        Ok::<_, Box<dyn Error + Send + Sync>>((sender, stream))
    });
    let (_endpoint, conn) = accept.await??;
    let (_reply, mut stream) = conn.accept_bi().await?;
    let mut buf = vec![0; chunk];
    let mut bytes = 0;
    {
        let mut out = BufWriter::with_capacity(chunk, &mut file);
        while let Some(n) = stream.read(&mut buf).await? {
            out.write_all(&buf[..n])?;
            bytes += n;
        }
        out.flush()?;
    }
    file.sync_all()?;
    let end = Instant::now();
    file.rewind()?;
    let mut digest = Context::new(&SHA256);
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    let hash = digest.finish();
    let hashed = Instant::now();
    let _sender = tx.await??;
    println!(
        r#"{{"bytes":{},"sha256":"{}","handshake_ms":{},"transfer_ms":{},"sha256_ms":{}}}"#,
        bytes,
        hash.as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        (ready - begin).as_secs_f64() * 1000.,
        (end - ready).as_secs_f64() * 1000.,
        (hashed - end).as_secs_f64() * 1000.
    );
    Ok(())
}
