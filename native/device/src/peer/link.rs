//! Ordered file frames. Relay keys are ephemeral and never sent to the Hub.
use super::{Job, Token};
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use bytes::Bytes;
use ring::{aead, agreement, hkdf, rand::SystemRandom};
use serde_json::{Value, json};
use std::{fmt, time::Duration};
use tokio::{sync::mpsc, time::timeout};
use tokio_tungstenite::tungstenite::Message;

pub const MAX_PAYLOAD: usize = 1024 * 1024;
pub const MAX_PACKET: usize = MAX_PAYLOAD + 65537;

#[derive(Debug)]
pub struct Network(pub &'static str);
impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Network {}

#[async_trait]
pub trait Link: Send {
    async fn send(&mut self, data: Vec<u8>) -> Result<()>;
    async fn recv(&mut self) -> Result<Vec<u8>>;
    fn route(&self) -> &'static str;
    fn sample(&self) -> Value {
        json!({})
    }
    fn activate(&mut self, _token: Token) -> bool {
        false
    }
}

struct Local {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}
pub fn local() -> (LocalLink, LocalLink) {
    let (tx, rx) = mpsc::channel(12);
    let (other, back) = mpsc::channel(12);
    (
        Box::new(Local { tx, rx: back }),
        Box::new(Local { tx: other, rx }),
    )
}
type LocalLink = Box<dyn Link>;

#[async_trait]
impl Link for Local {
    async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        self.tx
            .send(data)
            .await
            .map_err(|_| anyhow!("local link closed"))
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.rx.recv().await.context("local link closed")
    }
    fn route(&self) -> &'static str {
        "local"
    }
}

struct Length;
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        64
    }
}
struct Cipher {
    key: aead::LessSafeKey,
    count: u64,
}
impl Cipher {
    fn new(key: &[u8]) -> Result<Self> {
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key)
            .map_err(|_| anyhow!("invalid relay key"))?;
        Ok(Self {
            key: aead::LessSafeKey::new(key),
            count: 0,
        })
    }
    fn nonce(&mut self) -> Result<aead::Nonce> {
        self.count = self
            .count
            .checked_add(1)
            .context("relay session exhausted")?;
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.count.to_be_bytes());
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }
}
pub struct Relay {
    token: Token,
    tx: mpsc::Sender<Message>,
    rx: mpsc::Receiver<Bytes>,
    seal: Cipher,
    open: Cipher,
}
impl Relay {
    pub async fn connect(
        job: &Job,
        signal: &mut mpsc::Receiver<Value>,
        rx: mpsc::Receiver<Bytes>,
    ) -> Result<Self> {
        let private =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .map_err(|_| anyhow!("relay setup failed"))?;
        let public = private
            .compute_public_key()
            .map_err(|_| anyhow!("relay setup failed"))?;
        job.signal(json!({"key":hex::encode(public.as_ref())}))
            .await?;
        let reply = signal.recv().await.context("relay setup interrupted")?;
        let mut bytes = [0; 32];
        hex::decode_to_slice(
            reply["key"].as_str().context("missing peer key")?,
            &mut bytes,
        )?;
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, bytes);
        let (a, b) = agreement::agree_ephemeral(private, &peer, |shared| -> Result<_> {
            let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &job.token);
            let prk = salt.extract(shared);
            let mut keys = [0; 64];
            prk.expand(&[b"tw-file-1"], Length)
                .and_then(|okm| okm.fill(&mut keys))
                .map_err(|_| anyhow!("relay setup failed"))?;
            Ok((Cipher::new(&keys[..32])?, Cipher::new(&keys[32..])?))
        })
        .map_err(|_| anyhow!("relay setup failed"))??;
        let (seal, open) = if job.source { (a, b) } else { (b, a) };
        Ok(Self {
            token: job.token,
            tx: job.ws.clone(),
            rx,
            seal,
            open,
        })
    }
}
#[async_trait]
impl Link for Relay {
    async fn send(&mut self, mut data: Vec<u8>) -> Result<()> {
        let nonce = self.seal.nonce()?;
        self.seal
            .key
            .seal_in_place_append_tag(nonce, aead::Aad::from(self.token), &mut data)
            .map_err(|_| anyhow!("relay encryption failed"))?;
        let mut frame = Vec::with_capacity(16 + data.len());
        frame.extend_from_slice(&self.token);
        frame.extend_from_slice(&data);
        self.tx
            .send(Message::Binary(frame.into()))
            .await
            .map_err(|_| anyhow!("relay closed"))
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut data = self.rx.recv().await.context("relay closed")?.to_vec();
        let nonce = self.open.nonce()?;
        let len = self
            .open
            .key
            .open_in_place(nonce, aead::Aad::from(self.token), &mut data)
            .map_err(|_| anyhow!("relay authentication failed"))?
            .len();
        data.truncate(len);
        Ok(data)
    }
    fn route(&self) -> &'static str {
        "relay"
    }
}

pub struct Pipe<'a> {
    pub link: &'a mut dyn Link,
    pub first_payload: Option<std::time::Instant>,
}
impl<'a> Pipe<'a> {
    pub fn new(link: &'a mut dyn Link) -> Self {
        Self {
            link,
            first_payload: None,
        }
    }
    pub async fn send(&mut self, meta: Value, payload: &[u8]) -> Result<()> {
        if meta["op"] == "data" && self.first_payload.is_none() {
            self.first_payload = Some(std::time::Instant::now());
        }
        ensure!(payload.len() <= MAX_PAYLOAD, "invalid payload length");
        let mut data = Vec::with_capacity(256 + payload.len());
        data.extend_from_slice(&[0, 0]);
        serde_json::to_writer(&mut data, &meta)?;
        let n = u16::try_from(data.len() - 2).context("metadata too large")?;
        data[..2].copy_from_slice(&n.to_be_bytes());
        data.extend_from_slice(payload);
        timeout(Duration::from_secs(60), self.link.send(data))
            .await
            .context(Network("link write timeout"))?
            .context(Network("link write failed"))
    }
    pub async fn control(&mut self, meta: Value) -> Result<()> {
        self.send(meta, &[]).await
    }
    pub async fn recv(&mut self, op: &str) -> Result<(Value, Bytes)> {
        self.expect(&[op]).await
    }
    pub async fn expect(&mut self, ops: &[&str]) -> Result<(Value, Bytes)> {
        loop {
            let frame = timeout(Duration::from_secs(90), self.link.recv())
                .await
                .context(Network("link read timeout"))?
                .context(Network("link read interrupted"))?;
            ensure!(
                (2..=MAX_PACKET).contains(&frame.len()),
                "invalid packet size"
            );
            let n = u16::from_be_bytes([frame[0], frame[1]]) as usize + 2;
            ensure!(
                n <= frame.len() && frame.len() - n <= MAX_PAYLOAD,
                "invalid packet"
            );
            let meta: Value = serde_json::from_slice(&frame[2..n])?;
            let op = meta["op"].as_str().context("missing file operation")?;
            if op == "busy" {
                continue;
            }
            ensure!(ops.contains(&op), "unexpected file message");
            return Ok((meta, Bytes::from(frame).slice(n..)));
        }
    }
    // Hashing a large source tree can take longer than the peer's read deadline.
    pub async fn slow<T: Send + 'static>(
        &mut self,
        op: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let mut work = tokio::task::spawn_blocking(op);
        loop {
            tokio::select! {
                res=&mut work=>return res?,
                _=tokio::time::sleep(Duration::from_secs(15))=>self.control(json!({"op":"busy"})).await?
            }
        }
    }
}
