//! Owner-approved LAN control. Only the loopback configuration API can alter grants.
use crate::{Runtime, config::Config};
use anyhow::{Context, Result, bail, ensure};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::{File, OpenOptions},
    io::Write,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{task::JoinSet, time::timeout};
use tw_lan::{Advert, Connection, Endpoint, Identity, fingerprint};
use tw_protocol::{MAX_FRAME, sha256};

#[derive(Clone, Serialize, Deserialize)]
struct Grant {
    cert: String,
    name: String,
    commands: bool,
    files: bool,
}
#[derive(Clone, Serialize, Deserialize)]
struct Book {
    #[serde(default)]
    port: u16,
    scope: String,
    identity: Identity,
    peers: BTreeMap<String, Grant>,
}
struct Pending {
    grant: Grant,
    code: String,
    address: Ipv4Addr,
}
struct State {
    book: Book,
    until: Option<Instant>,
    pending: Option<Pending>,
    log: File,
    jobs: HashMap<String, String>,
    scopes: HashMap<String, tokio_util::sync::CancellationToken>,
    seen: VecDeque<(String, String)>,
    connections: HashMap<usize, (String, Connection)>,
    ips: Vec<Ipv4Addr>,
    announced: bool,
}
fn tls(book: &Book, pair: bool) -> Result<quinn::ServerConfig> {
    tw_lan::server(
        &book.identity,
        book.peers.values().map(|p| p.cert.as_str()),
        pair,
    )
}
impl State {
    fn audit(&mut self, peer: &str, action: &str, task: &str, status: &str) -> Result<()> {
        let record = json!({"time":chrono::Utc::now().to_rfc3339(),"route":"lan","controller":peer,"action":action,"task_id":task,"status":status});
        writeln!(self.log, "{record}")?;
        self.log.flush()?;
        Ok(())
    }
    fn pairing(&self) -> bool {
        self.until.is_some_and(|i| Instant::now() < i)
    }
}
pub struct Service {
    state: Mutex<State>,
    path: PathBuf,
    endpoint: Endpoint,
    id: String,
    files_ok: bool,
}
impl Drop for Service {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"LAN disabled");
    }
}
fn audit_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(meta.is_file(), "无效的局域网审计路径");
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && meta.mode() & 0o077 == 0
                && meta.nlink() == 1
                && meta.uid() == nix::unistd::geteuid().as_raw(),
            "无效的审计权限"
        );
    }
    #[cfg(windows)]
    crate::windows::trusted(path, crate::windows::Access::Private)?;
    Ok(file)
}
impl Service {
    pub fn open(config: &Path, cfg: &Config) -> Result<Arc<Self>> {
        let sidecar = |suffix: &str| {
            let mut name = config.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        };
        let path = sidecar(".lan.json");
        let scope = sha256(serde_json::to_vec(&(
            &cfg.server_url,
            &cfg.device_id,
            &cfg.key,
        ))?);
        let old = Config::read_private(&path)?
            .map(|raw| serde_json::from_slice::<Book>(&raw))
            .transpose()?;
        let mut book = match old.filter(|v| v.scope == scope) {
            Some(saved) => saved,
            None => Book {
                port: 0,
                scope,
                identity: Identity::generate()?,
                peers: BTreeMap::new(),
            },
        };
        let log = audit_file(&sidecar(".lan-audit.jsonl"))?;
        let cfg_tls = tls(&book, false)?;
        let endpoint = Endpoint::server(cfg_tls.clone(), (Ipv4Addr::UNSPECIFIED, book.port).into())
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::AddrInUse {
                    Endpoint::server(cfg_tls, (Ipv4Addr::UNSPECIFIED, 0).into())
                } else {
                    Err(e)
                }
            })?;
        let port = endpoint.local_addr()?.port();
        if book.port != port {
            book.port = port;
            Config::save_private(&path, &book)?;
        }
        let mut state = State {
            book,
            until: None,
            pending: None,
            log,
            jobs: HashMap::new(),
            scopes: HashMap::new(),
            seen: VecDeque::new(),
            connections: HashMap::new(),
            ips: vec![],
            announced: false,
        };
        state.audit("owner", "listen", "", cfg.lan_mode())?;
        // A file-only grant must never include the authority database itself.
        let parent = config.parent().context("缺少目录")?.canonicalize()?;
        let controller = std::env::home_dir()
            .and_then(|h| h.canonicalize().ok())
            .map(|h| h.join(".team-workers-lan"));
        let files_ok = !cfg.allowed_roots.is_empty()
            && !cfg.extra.contains_key("host_root")
            && cfg.allowed_roots.iter().all(|p| {
                crate::files::expand(p)
                    .and_then(|r| Ok(r.canonicalize()?))
                    .is_ok_and(|r| {
                        !parent.starts_with(&r)
                            && controller.as_ref().is_none_or(|c| !c.starts_with(&r))
                    })
            });
        Ok(Arc::new(Self {
            state: Mutex::new(state),
            path,
            endpoint,
            id: cfg.device_id.clone(),
            files_ok,
        }))
    }

    pub fn local(&self, action: Option<&Value>) -> Result<Value> {
        let mut s = self.state.lock();
        if let Some(a) = action {
            match a["action"].as_str().unwrap_or_default() {
                "pair" => {
                    ensure!(s.book.peers.len() < 32, "授权已满");
                    s.audit("owner", "pair", "", "opened")?;
                    self.endpoint.set_server_config(Some(tls(&s.book, true)?));
                    s.pending = None;
                    s.until = Some(Instant::now() + Duration::from_secs(120));
                }
                "deny" => {
                    self.endpoint.set_server_config(Some(tls(&s.book, false)?));
                    s.until = None;
                    s.pending = None;
                    s.audit("owner", "pair", "", "closed")?;
                }
                "approve" => {
                    ensure!(s.pairing(), "配对已过期");
                    let mut grant = {
                        let p = s.pending.as_ref().context("没有配对请求")?;
                        ensure!(
                            a["fingerprint"] == fingerprint(&p.grant.cert)?
                                && a["code"].as_str() == Some(&p.code),
                            "请核对控制端显示的配对码"
                        );
                        p.grant.clone()
                    };
                    grant.commands = a["commands"] == true;
                    grant.files = a["files"] == true;
                    ensure!(grant.commands || grant.files, "请至少授予一项权限");
                    ensure!(
                        !grant.files || self.files_ok,
                        "文件访问需先设置独立的允许目录"
                    );
                    let fp = fingerprint(&grant.cert)?;
                    ensure!(!s.book.peers.contains_key(&fp), "已配对");
                    let mut next = s.book.clone();
                    next.peers.insert(fp.clone(), grant);
                    let cfg = tls(&next, false)?;
                    s.audit(&fp, "approve", "", "owner")?;
                    Config::save_private(&self.path, &next)?;
                    s.book = next;
                    self.endpoint.set_server_config(Some(cfg));
                    s.until = None;
                    s.pending = None;
                }
                "revoke" => {
                    let fp = a["fingerprint"].as_str().context("缺少指纹")?;
                    let mut next = s.book.clone();
                    next.peers.remove(fp).context("授权不存在")?;
                    let cfg = tls(&next, false)?;
                    Config::save_private(&self.path, &next)?;
                    s.book = next;
                    s.until = None;
                    s.pending = None;
                    self.endpoint.set_server_config(Some(cfg));
                    for (peer, c) in s.connections.values() {
                        if peer == fp {
                            c.close(1u32.into(), b"revoked");
                        }
                    }
                    if let Some(scope) = s.scopes.remove(fp) {
                        scope.cancel();
                    }
                    s.jobs.retain(|_, peer| peer != fp);
                    s.audit(fp, "revoke", "", "owner")?;
                }
                _ => bail!("未知的本机操作"),
            }
        }
        let port = self.endpoint.local_addr()?.port();
        let invitation = |ip| {
            Advert {
                id: self.id.clone(),
                cert: s.book.identity.cert.clone(),
                address: SocketAddrV4::new(ip, port),
            }
            .invite()
        };
        let peers:Vec<_>=s.book.peers.iter().map(|(fp,p)|json!({"fingerprint":fp,"name":p.name,"commands":p.commands,"files":p.files&&self.files_ok})).collect();
        let pending = if s.pairing() {
            s.pending.as_ref().map(|p|json!({"name":p.grant.name,"address":p.address,"fingerprint":fingerprint(&p.grant.cert).ok()}))
        } else {
            None
        };
        let remaining = s.until.map_or(0, |end| {
            end.saturating_duration_since(Instant::now()).as_secs()
        });
        Ok(
            json!({"port":port,"device_id":self.id,"fingerprint":fingerprint(&s.book.identity.cert)?,"peers":peers,"pending":pending,"pairing":s.pairing(),"remaining":remaining,"files_available":self.files_ok,"mdns":s.announced,"addresses":s.ips,"invites":s.ips.iter().map(|ip|invitation(*ip)).collect::<Result<Vec<_>>>()?,"loopback":invitation(Ipv4Addr::LOCALHOST)?}),
        )
    }
    fn offer(&self, conn: &Connection, v: &Value) -> Result<Value> {
        let mut s = self.state.lock();
        ensure!(
            s.pairing() && s.pending.is_none(),
            "设备未开放配对或正在确认其他请求"
        );
        let cert = v["cert"].as_str().context("无效的证书")?.to_string();
        let fp = fingerprint(&cert)?;
        ensure!(
            !s.book.peers.contains_key(&fp) && cert != s.book.identity.cert,
            "已配对"
        );
        let name = v["name"]
            .as_str()
            .filter(|n| !n.trim().is_empty() && n.len() <= 96 && !n.chars().any(char::is_control))
            .context("无效的控制端名称")?
            .to_string();
        let code = tw_lan::pairing_code(conn, &cert)?;
        let std::net::IpAddr::V4(address) = conn.remote_address().ip() else {
            bail!("IPv4 only")
        };
        s.audit(&fp, "pair", "", "pending")?;
        s.pending = Some(Pending {
            grant: Grant {
                cert,
                name,
                commands: false,
                files: false,
            },
            code,
            address,
        });
        Ok(json!({"ok":true,"pending":true}))
    }
    fn allowed(&self, s: &State, fp: &str, tool: &str, args: &Value) -> bool {
        let Some(p) = s.book.peers.get(fp) else {
            return false;
        };
        match tool {
            "exec" | "start_job" => p.commands,
            "cancel_job" | "query_job" => {
                p.commands
                    && args["job_id"]
                        .as_str()
                        .and_then(|id| s.jobs.get(id))
                        .is_some_and(|owner| owner == fp)
            }
            "file_read" | "file_write" | "file_list" | "transfer" => p.files && self.files_ok,
            _ => false,
        }
    }
    async fn dispatch(&self, run: &Runtime, fp: &str, req: Value) -> Result<Value> {
        let task = req["request"]
            .as_str()
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .context("无效的请求编号")?;
        let tool = req["tool"]
            .as_str()
            .filter(|t| tw_protocol::TOOLS.contains(t) || *t == "transfer")
            .context("未知操作")?;
        let args = &req["arguments"];
        ensure!(args.is_object(), "无效的参数");
        let scope = {
            let mut s = self.state.lock();
            if !self.allowed(&s, fp, tool, args) {
                s.audit(fp, tool, task, "denied")?;
                bail!("设备主人未授权此操作")
            }
            ensure!(
                !s.seen.iter().any(|(p, r)| p == fp && r == task),
                "拒绝重复请求"
            );
            s.audit(fp, tool, task, "accepted")?;
            if s.seen.len() >= 4096 {
                s.seen.pop_front();
            }
            s.seen.push_back((fp.to_owned(), task.to_owned()));
            s.scopes
                .entry(fp.to_string())
                .or_insert_with(|| run.executor.scope())
                .clone()
        };
        let result = run
            .execute(task, tool, args.clone(), Some(&scope))
            .await
            .unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()}));
        let mut s = self.state.lock();
        if tool == "start_job"
            && let Some(id) = result["job_id"].as_str()
            && !scope.is_cancelled()
        {
            s.jobs.retain(|id, _| run.executor.contains_job(id));
            s.jobs.insert(id.into(), fp.into());
        }
        s.audit(
            fp,
            tool,
            task,
            if result["ok"] == true {
                "completed"
            } else {
                "failed"
            },
        )?;
        Ok(
            json!({"ok":true,"route":"lan","device_id":self.id,"task_id":task,"state":"done","result":result}),
        )
    }
    async fn session(&self, conn: &Connection, run: &Runtime) -> Result<()> {
        let peer = tw_lan::peer_cert(conn);
        let fp = peer.as_deref().map(fingerprint).transpose()?;
        if let Some(fp) = &fp {
            let mut s = self.state.lock();
            ensure!(
                s.book
                    .peers
                    .get(fp)
                    .is_some_and(|p| Some(&p.cert) == peer.as_ref()),
                "控制端未获授权"
            );
            s.connections
                .insert(conn.stable_id(), (fp.clone(), conn.clone()));
        }
        loop {
            let (mut tx, mut rx) = timeout(Duration::from_secs(35), conn.accept_bi()).await??;
            let raw = timeout(
                Duration::from_secs(10),
                rx.read_to_end(if fp.is_some() { MAX_FRAME } else { 4096 }),
            )
            .await??;
            let req: Value = serde_json::from_slice(&raw)?;
            ensure!(req["device_id"] == self.id, "目标设备不符");
            let result = match (fp.as_deref(), req["type"].as_str()) {
                (None, Some("pair")) => self.offer(conn, &req),
                (Some(k), Some("hello")) => {
                    let s = self.state.lock();
                    let grant = s.book.peers.get(k).context("已撤销")?;
                    Ok(
                        json!({"ok":true,"device_id":self.id,"display_name":run.cfg.display_name,"platform":std::env::consts::OS,"status":"online","route":"lan","commands":grant.commands,"files":grant.files&&self.files_ok}),
                    )
                }
                (Some(k), Some("task")) => self.dispatch(run, k, req).await,
                _ => bail!("未授权请求"),
            };
            let reply = result.unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()}));
            let bytes = serde_json::to_vec(&reply)?;
            ensure!(bytes.len() <= MAX_FRAME + 4096, "回执过大");
            timeout(Duration::from_secs(15), tx.write_all(&bytes)).await??;
            tx.finish()?;
        }
    }
    pub async fn listen(self: Arc<Self>, run: Arc<Runtime>) {
        let mut tasks = JoinSet::new();
        let mut beacon = None;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _=tick.tick()=>{
                    let ips=tw_lan::addresses();
                    let mut s=self.state.lock();
                    if ips!=s.ips || beacon.is_none(){
                        s.ips=ips;
                        beacon=tw_lan::announce(&self.id,&s.book.identity.cert,self.endpoint.local_addr().unwrap().port(),&s.ips).ok();
                        s.announced=beacon.is_some();
                    }
                    if s.until.is_some() && !s.pairing(){
                        s.until=None;s.pending=None;
                        if let Ok(cfg)=tls(&s.book,false){self.endpoint.set_server_config(Some(cfg));}
                    }
                }
                Some(_)=tasks.join_next()=>{}
                incoming=self.endpoint.accept()=>{
                    let Some(incoming)=incoming else{break};
                    if tasks.len()>=32 || !matches!(incoming.remote_address().ip(),std::net::IpAddr::V4(ip) if tw_lan::local(ip)){
                        incoming.refuse();continue;
                    }
                    let svc=self.clone();let run=run.clone();
                    tasks.spawn(async move{
                        if let Ok(Ok(c))=timeout(Duration::from_secs(5),incoming).await{
                            let _=svc.session(&c,&run).await;
                            svc.state.lock().connections.remove(&c.stable_id());
                        }
                    });
                }
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn duplicate_and_ungranted_requests_never_run() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("private/device.json");
        let mut cfg = Config {
            device_id: "offline-test".into(),
            allowlist: Some(vec!["echo".into()]),
            ..Default::default()
        };
        cfg.extra.insert("lan_mode".into(), json!("lan"));
        cfg.save(&path)?;
        let service = Service::open(&path, &cfg)?;
        let runtime = Runtime::new(Arc::new(cfg))?;
        let cert = Identity::generate()?.cert;
        let fp = fingerprint(&cert)?;
        let req = json!({"tool":"exec","request":"0123456789abcdef0123456789abcdef","arguments":{"command":["echo","once"]}});
        assert!(service.dispatch(&runtime, &fp, req.clone()).await.is_err());
        service.state.lock().book.peers.insert(
            fp.clone(),
            Grant {
                cert,
                name: "test".into(),
                commands: true,
                files: false,
            },
        );
        assert_eq!(
            service.dispatch(&runtime, &fp, req.clone()).await?["result"]["stdout"],
            "once\n"
        );
        assert!(
            service
                .dispatch(&runtime, &fp, req)
                .await
                .unwrap_err()
                .to_string()
                .contains("重复")
        );
        let audit =
            std::fs::read_to_string(path.parent().unwrap().join("device.json.lan-audit.jsonl"))?;
        assert_eq!(audit.matches("accepted").count(), 1);
        assert!(!audit.contains("once"));
        Ok(())
    }
}
