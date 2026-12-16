//! One QUIC connection and one bidirectional stream per helper. The parent
//! authenticates the application handshake and owns all transfer framing.
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig,
};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use std::{
    error::Error,
    fs::{self, File},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::{mpsc, oneshot},
    time::timeout,
};

const ALPN: &[u8] = b"tw-file-1";
const BUFFER: usize = 64 * 1024;
type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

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

struct Link {
    // Keep both handles alive until the pipe is closed.
    _endpoint: Endpoint,
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
}

async fn connect(addr: SocketAddr, dir: &Path, output: &mut File) -> Result<Link> {
    let cert = CertificateDer::from(fs::read(dir.join("cert.der"))?);
    // Quinn's rustls-ring provider is shared between client and server.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (endpoint, connection, (send, recv)) = if addr.port() == 0 {
        let key = PrivatePkcs8KeyDer::from(fs::read(dir.join("key.der"))?);
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        cfg.transport_config(config());
        let endpoint = Endpoint::server(cfg, addr)?;
        writeln!(output, "PORT {}", endpoint.local_addr()?.port())?;
        let incoming = endpoint.accept().await.ok_or("listener closed")?;
        let conn = incoming.await?;
        endpoint.set_server_config(None);
        let pair = conn.accept_bi().await?;
        (endpoint, conn, pair)
    } else {
        let mut trust = RootCertStore::empty();
        trust.add(cert.clone())?;
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(trust)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        cfg.transport_config(config());
        let bind = if addr.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let mut endpoint = Endpoint::client(bind)?;
        endpoint.set_default_client_config(cfg);
        let conn = endpoint.connect(addr, "localhost")?.await?;
        let chain = conn
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .ok_or("missing server certificate")?;
        if chain.first() != Some(&cert) {
            return Err("server certificate does not match".into());
        }
        let pair = conn.open_bi().await?;
        (endpoint, conn, pair)
    };
    output.write_all(b"READY\n")?;
    Ok(Link {
        _endpoint: endpoint,
        connection,
        send,
        recv,
    })
}

// Duplicate pipe handles so reads and writes are binary even on Windows. A
// blocked stdio thread must not keep the Tokio runtime alive on peer failure.
fn pipes() -> io::Result<(File, File)> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Ok((
            io::stdin().as_fd().try_clone_to_owned()?.into(),
            io::stdout().as_fd().try_clone_to_owned()?.into(),
        ))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Ok((
            io::stdin().as_handle().try_clone_to_owned()?.into(),
            io::stdout().as_handle().try_clone_to_owned()?.into(),
        ))
    }
}

fn read_input(mut input: File, tx: mpsc::Sender<io::Result<Vec<u8>>>) {
    loop {
        let mut block = vec![0; BUFFER];
        match input.read(&mut block) {
            Ok(0) => break,
            Ok(n) => block.truncate(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let _ = tx.blocking_send(Err(e));
                break;
            }
        }
        if tx.blocking_send(Ok(block)).is_err() {
            break;
        }
    }
}

async fn upload(mut send: SendStream, mut rx: mpsc::Receiver<io::Result<Vec<u8>>>) -> Result<()> {
    while let Some(block) = rx.recv().await {
        send.write_all(&block?).await?;
    }
    send.finish()?;
    // Give the last write a bounded opportunity to drain on normal EOF.
    let _ = timeout(Duration::from_millis(500), send.stopped()).await;
    Ok(())
}

async fn download(mut recv: RecvStream, mut output: File) -> Result<()> {
    let mut block = vec![0; BUFFER];
    while let Some(n) = recv.read(&mut block).await? {
        output.write_all(&block[..n])?;
    }
    Ok(())
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (host, port, dir) = match args.as_slice() {
        [op, host, dir] if op == "listen" => (host, 0, dir),
        [op, host, port, dir] if op == "connect" => {
            let port: std::num::NonZeroU16 = port.to_str().ok_or("invalid port")?.parse()?;
            (host, port.get(), dir)
        }
        _ => return Err("expected listen IP DIR or connect IP PORT DIR".into()),
    };
    let ip: IpAddr = host.to_str().ok_or("invalid address")?.parse()?;
    if ip.is_multicast() || (port != 0 && ip.is_unspecified()) {
        return Err("invalid peer address".into());
    }
    let (input, mut output) = pipes()?;
    let (tx, rx) = mpsc::channel(4);
    let (finished, eof) = oneshot::channel();
    thread::spawn(move || {
        read_input(input, tx);
        let _ = finished.send(());
    });
    let addr = SocketAddr::new(ip, port);
    let link = tokio::select! {
        _ = eof => return Ok(()),
        opened = timeout(Duration::from_secs(15), connect(addr, dir.as_ref(), &mut output)) => opened??,
    };
    let (done, written) = oneshot::channel();
    let runtime = Handle::current();
    thread::spawn(move || {
        let _ = done.send(runtime.block_on(download(link.recv, output)));
    });
    tokio::select! {
        result = upload(link.send, rx) => result,
        result = written => result?,
        _ = link.connection.closed() => Ok(()),
    }
}
