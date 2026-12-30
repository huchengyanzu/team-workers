//! Resolve one authenticated transport before dispatch. No command retries.
use crate::{Args, Config, Hub};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::{sleep, timeout};
use tw_lan::{Advert, Identity, Session, fingerprint};
use tw_protocol::{sha256, token};

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Auto,
    Lan,
    Hub,
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Browse untrusted mDNS announcements.
    Discover,
    /// Enter the displayed code on the device owner's local settings page.
    Pair {
        device_id: String,
        #[arg(long)]
        invite: Option<String>,
        #[arg(long, default_value = "team-workers-client")]
        name: String,
    },
    /// Show locally pinned devices without contacting the network.
    Peers,
    /// Forget the local pin. Revoke access separately on the device.
    Forget { device_id: String },
}

#[derive(Serialize, Deserialize)]
pub struct Book {
    me: Identity,
    peers: BTreeMap<String, Advert>,
    // One mDNS browse for a whole list, even with many unreachable devices.
    #[serde(skip)]
    discovered: tokio::sync::OnceCell<Vec<Advert>>,
}
pub struct Direct {
    session: Session,
    hello: Value,
}
const WINDOW: Duration = Duration::from_millis(1800);

fn private(path: &Path, dir: bool) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(
        if dir { meta.is_dir() } else { meta.is_file() },
        "无效的本地配对存储"
    );
    #[cfg(windows)]
    {
        tw_files::windows::trusted(path, tw_files::windows::Access::Private)?;
        if !dir {
            tw_files::windows::private_file(&File::open(path)?)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no arguments or memory preconditions.
        ensure!(
            meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o077 == 0
                && (dir || meta.nlink() == 1),
            "配对目录和文件需仅限本人访问"
        );
    }
    Ok(())
}
pub fn path(args: &Args, cfg: &Config) -> Result<PathBuf> {
    let root = PathBuf::from(
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .context("缺少用户目录")?,
    );
    ensure!(root.is_absolute(), "用户目录需为绝对路径");
    let scope = sha256(serde_json::to_vec(&(
        args.base.as_ref().or(cfg.server.as_ref()),
        args.token.as_ref().or(cfg.token.as_ref()),
    ))?);
    Ok(root.join(".team-workers-lan").join(format!("{scope}.json")))
}
pub fn read(path: &Path) -> Result<Option<Book>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    private(path.parent().unwrap(), true)?;
    private(path, false)?;
    let b: Book = serde_json::from_slice(&fs::read(path)?).context("无法读取局域网配对记录")?;
    Ok(Some(b))
}
fn lock(path: &Path) -> Result<File> {
    let dir = path.parent().unwrap();
    if !dir.try_exists()? {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }
    private(dir, true)?;
    let f = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("lock"))?;
    f.try_lock().context("另一个进程正在修改配对")?;
    Ok(f)
}
fn save(path: &Path, b: &Book) -> Result<()> {
    let mut f = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    private(f.path(), false)?;
    f.write_all(&serde_json::to_vec(b)?)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    Ok(())
}
fn summary(ad: &Advert) -> Result<Value> {
    Ok(json!({"device_id":ad.id,"address":ad.address,"fingerprint":fingerprint(&ad.cert)?}))
}
fn checked(v: Value) -> Result<Value> {
    ensure!(
        v["ok"] == true,
        "{}",
        v["error"].as_str().unwrap_or("设备拒绝操作")
    );
    Ok(v)
}

pub async fn manage(path: &Path, cmd: &Command) -> Result<Value> {
    match cmd {
        Command::Discover => {
            let items = tw_lan::discover(WINDOW).await?;
            Ok(json!({"devices":items.iter().map(summary).collect::<Result<Vec<_>>>()?}))
        }
        Command::Peers => {
            let b = read(path)?;
            let items = b
                .iter()
                .flat_map(|b| b.peers.values())
                .map(summary)
                .collect::<Result<Vec<_>>>()?;
            Ok(json!({"devices":items}))
        }
        Command::Forget { device_id } => {
            let _guard = lock(path)?;
            let mut b = read(path)?.context("未配对")?;
            b.peers.remove(device_id).context("未配对")?;
            save(path, &b)?;
            Ok(json!({"forgotten":device_id}))
        }
        Command::Pair {
            device_id,
            invite,
            name,
        } => {
            let _guard = lock(path)?;
            let mut b = match read(path)? {
                Some(b) => b,
                None => Book {
                    me: Identity::generate()?,
                    peers: BTreeMap::new(),
                    discovered: Default::default(),
                },
            };
            ensure!(
                !b.peers.contains_key(device_id),
                "已配对，请先在设备上撤销并执行 lan forget"
            );
            let ad = if let Some(s) = invite {
                Advert::parse(s)?
            } else {
                let items = tw_lan::discover(WINDOW).await?;
                let mut matches = items.into_iter().filter(|a| &a.id == device_id);
                let ad = matches
                    .next()
                    .context("未发现设备，可从本机页面复制 --invite 邀请信息")?;
                ensure!(
                    matches.all(|other| other.cert == ad.cert),
                    "同名设备，请使用本机页面的 --invite"
                );
                ad
            };
            ensure!(&ad.id == device_id, "邀请的设备 ID 不符");
            let conn = Session::open(ad.address, &ad.cert, None).await?;
            let code = tw_lan::pairing_code(&conn.conn, &b.me.cert)?;
            checked(
                timeout(
                    Duration::from_secs(5),
                    conn.rpc(
                        &json!({"type":"pair","device_id":device_id,"cert":b.me.cert,"name":name}),
                    ),
                )
                .await??,
            )?;
            drop(conn);
            eprintln!(
                "配对码 {code}  请在设备本机输入并授权。控制端指纹 {}",
                fingerprint(&b.me.cert)?
            );
            let result = timeout(Duration::from_secs(120), async {
                loop {
                    sleep(Duration::from_millis(1000)).await;
                    if let Ok(d) = Direct::connect(&ad, &b.me).await {
                        break d.hello;
                    }
                }
            })
            .await
            .context("配对未获确认或已超时")?;
            b.peers.insert(device_id.clone(), ad);
            save(path, &b)?;
            Ok(result)
        }
    }
}
impl Direct {
    async fn connect(ad: &Advert, me: &Identity) -> Result<Self> {
        let session = Session::open(ad.address, &ad.cert, Some(me)).await?;
        let hello = checked(
            timeout(
                Duration::from_secs(2),
                session.rpc(&json!({"type":"hello","device_id":ad.id})),
            )
            .await??,
        )?;
        ensure!(hello["device_id"] == ad.id, "设备身份不匹配");
        Ok(Self { session, hello })
    }
    pub async fn task(&self, id: &str, tool: &str, args: Value) -> Result<Value> {
        ensure!(self.hello["device_id"] == id, "目标不匹配");
        let request = &sha256(token())[..32];
        let payload =
            json!({"type":"task","device_id":id,"request":request,"tool":tool,"arguments":args});
        let v = self
            .session
            .rpc(&payload)
            .await
            .with_context(|| format!("局域网回执丢失，请查设备审计 {request}，未转发到 Hub"))?;
        let v = checked(v)?;
        ensure!(
            v["task_id"] == request && v["device_id"] == id,
            "回执不匹配"
        );
        Ok(v)
    }
}
impl Book {
    pub async fn route(&self, id: &str) -> Result<Option<Direct>> {
        let Some(ad) = self.peers.get(id) else {
            return Ok(None);
        };
        let mut failure = None;
        if tw_lan::local(*ad.address.ip()) {
            match Direct::connect(ad, &self.me).await {
                Ok(d) => return Ok(Some(d)),
                Err(e) if !tw_lan::unavailable(&e) => failure = Some(e),
                _ => {}
            }
        }
        let items = self
            .discovered
            .get_or_init(|| async { tw_lan::discover(WINDOW).await.unwrap_or_default() })
            .await;
        for candidate in items
            .iter()
            .filter(|a| a.id == id && a.address != ad.address && a.cert == ad.cert)
            .take(4)
        {
            match Direct::connect(candidate, &self.me).await {
                Ok(d) => return Ok(Some(d)),
                Err(e) if !tw_lan::unavailable(&e) => failure = Some(e),
                _ => {}
            }
        }
        if let Some(err) = failure {
            return Err(err).context("局域网身份验证或握手失败，未转发到 Hub");
        }
        ensure!(
            !items.iter().any(|a| a.id == id && a.cert != ad.cert),
            "发现同名设备但指纹不匹配，未转发到 Hub"
        );
        Ok(None)
    }
}

pub async fn list(args: &Args, cfg: Config, mode: Mode, book: Option<Book>) -> Result<Value> {
    let limit_wait = book.as_ref().is_some_and(|b| !b.peers.is_empty());
    let lan = async {
        let mut online = Vec::new();
        if let Some(book) = book {
            let b = std::sync::Arc::new(book);
            let mut tasks = tokio::task::JoinSet::new();
            for id in b.peers.keys() {
                let (b, id) = (b.clone(), id.clone());
                tasks.spawn(async move { b.route(&id).await });
            }
            while let Some(r) = tasks.join_next().await {
                match r? {
                    Ok(Some(d)) => online.push(d.hello),
                    Ok(None) => continue,
                    Err(e) => eprintln!("直连设备不可用 {e}"),
                }
            }
        }
        Ok::<_, anyhow::Error>(online)
    };
    if mode == Mode::Lan {
        return Ok(json!({"devices":lan.await?}));
    }
    let remote = async {
        let hub = Hub::new(args, cfg)?;
        let request = hub.api("api/devices", None);
        if limit_wait {
            timeout(Duration::from_secs(4), request).await?
        } else {
            request.await
        }
    };
    let (online, remote) = tokio::join!(lan, remote);
    let online = online?;
    let mut result = match remote {
        Ok(v) => v,
        Err(e) if !online.is_empty() => {
            eprintln!("Hub 不可用，仅显示在线直连设备 ({e})");
            json!({"devices":[]})
        }
        Err(e) => bail!(e),
    };
    let devices = result["devices"].as_array_mut().context("设备列表无效")?;
    for row in devices.iter_mut() {
        row["route"] = json!("hub");
    }
    for local in online {
        devices.retain(|d| d["device_id"] != local["device_id"]);
        devices.push(local);
    }
    Ok(result)
}
