//! Commands are bound to trusted absolute paths at configuration time. No
//! implicit shell, PATH search at dispatch, or fallback to an unapproved tool.
use crate::config::{Config, check_parents};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    process::{Child, Command},
    sync::{Semaphore, watch},
};
use tokio_util::sync::CancellationToken;
use tw_protocol::{new_id, timeout};

fn norm(name: &str) -> String {
    if cfg!(windows) {
        name.to_lowercase()
    } else {
        name.to_string()
    }
}

pub(crate) fn approved(candidate: &Path) -> Option<PathBuf> {
    let real = candidate.canonicalize().ok()?;
    if !real.is_file() {
        return None;
    }
    check_parents(candidate).ok()?;
    check_parents(&real).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = real.metadata().ok()?;
        let uid = nix::unistd::geteuid().as_raw();
        let trusted = |u| u == 0 || u == uid;
        if meta.mode() & 0o111 == 0
            || meta.mode() & 0o022 != 0
            || !trusted(meta.uid())
            || !trusted(candidate.symlink_metadata().ok()?.uid())
            || candidate.parent()?.metadata().ok()?.mode() & 0o022 != 0
            || real.parent()?.metadata().ok()?.mode() & 0o022 != 0
        {
            return None;
        }
    }
    #[cfg(windows)]
    {
        crate::windows::trusted(&real, crate::windows::Access::Program).ok()?;
        let ext = real.extension()?.to_str()?.to_ascii_lowercase();
        if !matches!(ext.as_str(), "exe" | "com") {
            return None;
        }
    }
    Some(real)
}

enum Program {
    External(PathBuf),
    Embedded(&'static str),
}
fn bind(cfg: &Config) -> HashMap<String, Program> {
    let names = cfg.command_names();
    let mut search = if cfg!(windows) {
        let system =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
                .join("System32");
        vec![system.clone(), system.join("WindowsPowerShell/v1.0")]
    } else {
        vec![PathBuf::from("/bin"), PathBuf::from("/usr/bin")]
    };
    let cwd = std::env::current_dir().ok();
    if let Some(env) = std::env::var_os("PATH") {
        search.extend(
            std::env::split_paths(&env).filter(|p| p.is_absolute() && Some(p) != cwd.as_ref()),
        );
    }
    let mut out = HashMap::new();
    let mut embedded = Vec::new();
    let mut aliases: HashMap<String, HashSet<PathBuf>> = HashMap::new();
    for entry in &names {
        let name = entry.trim();
        if crate::tools::get().is_some()
            && let Some(tool) = crate::tools::NAMES.into_iter().find(|&s| s == norm(name))
        {
            embedded.push(tool);
            continue;
        }
        let path = Path::new(name);
        let paths = if path.is_absolute() {
            vec![path.to_path_buf()]
        } else if path.file_name() == Some(path.as_os_str()) {
            let file = if cfg!(windows) && path.extension().is_none() {
                format!("{name}.exe")
            } else {
                name.to_owned()
            };
            search.iter().map(|dir| dir.join(&file)).collect()
        } else {
            continue;
        };
        for candidate in paths {
            let Some(real) = approved(&candidate) else {
                continue;
            };
            for key in [&candidate, &real] {
                out.insert(norm(&key.to_string_lossy()), real.clone());
            }
            if let Some(alias) = candidate.file_name().and_then(|s| s.to_str()) {
                aliases.entry(norm(alias)).or_default().insert(real.clone());
            }
            if cfg!(windows)
                && let Some(stem) = candidate.file_stem().and_then(|s| s.to_str())
            {
                aliases.entry(norm(stem)).or_default().insert(real);
            }
            break;
        }
    }
    for (k, v) in aliases {
        if v.len() == 1 {
            out.insert(k, v.into_iter().next().unwrap());
        }
    }
    let mut programs: HashMap<_, _> = out
        .into_iter()
        .map(|(name, path)| (name, Program::External(path)))
        .collect();
    for tool in embedded {
        programs.insert(tool.to_owned(), Program::Embedded(tool));
    }
    programs
}

fn split(value: &Value) -> Result<Vec<String>> {
    let parts: Vec<String> = if let Some(raw) = value.as_str() {
        #[cfg(windows)]
        {
            let _ = raw;
            bail!("Windows 命令请使用 argv 数组，保留路径和参数边界")
        }
        #[cfg(not(windows))]
        {
            shlex::split(raw).context("命令引号不匹配")?
        }
    } else {
        serde_json::from_value(value.clone()).context("command 必须是字符串数组")?
    };
    ensure!(
        !parts.is_empty() && parts.iter().all(|v| !v.contains('\0')),
        "无效命令"
    );
    Ok(parts)
}

pub fn context() -> Value {
    #[cfg(windows)]
    return crate::windows::execution_context();
    #[cfg(not(windows))]
    json!({"modes":["current"],"user":std::env::var("USER").unwrap_or_default()})
}

#[derive(Clone)]
struct State {
    status: &'static str,
    exit: Option<i32>,
    elapsed: Duration,
}
struct Job {
    id: String,
    pid: u32,
    start: Instant,
    out: File,
    err: File,
    state: watch::Receiver<State>,
    stop: CancellationToken,
}

fn read(file: &File, offset: u64, max: usize) -> Result<(Vec<u8>, bool)> {
    let len = file.metadata()?.len();
    ensure!(offset <= len, "invalid cursor");
    let mut buffer = vec![0; (len - offset).min(max as u64) as usize];
    let mut read = 0;
    while read < buffer.len() {
        #[cfg(unix)]
        let n =
            std::os::unix::fs::FileExt::read_at(file, &mut buffer[read..], offset + read as u64)?;
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(
            file,
            &mut buffer[read..],
            offset + read as u64,
        )?;
        if n == 0 {
            break;
        }
        read += n;
    }
    buffer.truncate(read);
    Ok((buffer, offset + (read as u64) < len))
}

fn text(file: &File, max: usize) -> Result<(String, bool)> {
    let (data, cut) = read(file, 0, max)?;
    let mut s = String::from_utf8_lossy(&data).into_owned();
    if cut {
        s.push_str(&format!("\n...[输出已截断：超过 {max} 字节阈值]"));
    }
    Ok((s, cut))
}

impl Job {
    async fn wait(&self) -> State {
        let mut rx = self.state.clone();
        let _ = rx.wait_for(|s| s.status != "running").await;
        rx.borrow().clone()
    }
    fn snapshot(&self, max: usize, cursor: Option<&Value>, foreground: bool) -> Result<Value> {
        let s = self.state.borrow().clone();
        let elapsed = if s.status == "running" {
            self.start.elapsed()
        } else {
            s.elapsed
        };
        let mut result = if foreground {
            json!({"ok":s.status!="timeout" && s.status!="cancelled","timed_out":s.status=="timeout",
                "duration_ms":elapsed.as_millis(),"exit_code":s.exit})
        } else {
            json!({"ok":true,"job_id":self.id,"status":s.status,"pid":self.pid,"elapsed_ms":elapsed.as_millis(),
                "exit_code":s.exit,"note":match s.status {"timeout"=>"任务执行超时","cancelled"=>"已取消",_=>""}})
        };
        if foreground && s.status == "timeout" {
            result["error"] = json!("命令执行超时，已终止");
        }
        if let Some(cursor) = cursor.filter(|v| !v.is_null()) {
            ensure!(cursor.is_object(), "invalid cursor");
            let mut more = false;
            for (channel, file) in [("stdout", &self.out), ("stderr", &self.err)] {
                let offset = cursor
                    .get(channel)
                    .map_or(Some(0), Value::as_u64)
                    .context("invalid cursor")?;
                let (data, left) = read(file, offset, max.min(65536))?;
                more |= left;
                result["cursor"][channel] = json!(offset + data.len() as u64);
                result[format!("{channel}_b64")] = json!(STANDARD.encode(data));
            }
            result["more"] = json!(more);
            result["encoding"] = json!("utf-8");
        } else if s.status != "running" {
            let (out, out_cut) = text(&self.out, max)?;
            let (err, err_cut) = text(&self.err, max)?;
            result["stdout"] = json!(out);
            result["stderr"] = json!(err);
            result["truncated"] = json!({"stdout":out_cut,"stderr":err_cut});
        }
        Ok(result)
    }
}

async fn watch_child(
    mut child: Child,
    stop: CancellationToken,
    limit: Option<f64>,
    start: Instant,
) -> State {
    let sleep = async {
        if let Some(secs) = limit {
            tokio::time::sleep(Duration::from_secs_f64(secs)).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    let status = tokio::select! {
        biased;
        result=child.wait()=>{
            let exit=result.ok().and_then(|s|s.code());
            return State{status:if exit==Some(0){"finished"}else{"failed"},exit,elapsed:start.elapsed()};
        }
        _=stop.cancelled()=>"cancelled",
        _=sleep=>"timeout",
    };
    #[cfg(unix)]
    if let Some(id) = child.id() {
        use nix::{
            sys::signal::{Signal, killpg},
            unistd::Pid,
        };
        let _ = killpg(Pid::from_raw(id as i32), Signal::SIGKILL);
    }
    let _ = child.kill().await;
    State {
        status,
        exit: None,
        elapsed: start.elapsed(),
    }
}

pub struct Executor {
    paths: HashMap<String, Program>,
    jobs: Mutex<HashMap<String, Arc<Job>>>,
    slots: Arc<Semaphore>,
    limit: usize,
    max: usize,
    default_timeout: f64,
    cancel: CancellationToken,
}

impl Executor {
    pub fn new(cfg: &Config) -> Self {
        let limit = std::env::var("EXEC_MAX_CONCURRENCY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4)
            .clamp(1, 256);
        let max = std::env::var("EXEC_MAX_OUTPUT_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(8192)
            .clamp(1, 1024 * 1024);
        let default_timeout = std::env::var("EXEC_DEFAULT_TIMEOUT")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|n| *n > 0.0 && *n <= 86400.0)
            .unwrap_or(10.0);
        Self {
            paths: bind(cfg),
            jobs: Default::default(),
            slots: Arc::new(Semaphore::new(limit)),
            limit,
            max,
            default_timeout,
            cancel: CancellationToken::new(),
        }
    }
    pub fn cli(&self) -> Value {
        let preferred: &[&str] = if cfg!(windows) {
            &["pwsh", "powershell"]
        } else if cfg!(target_os = "macos") {
            &["zsh", "bash", "sh"]
        } else {
            &["bash", "sh", "zsh"]
        };
        let shells: Vec<_> = ["zsh", "bash", "sh", "pwsh", "powershell"]
            .into_iter()
            .filter(|s| self.paths.contains_key(*s))
            .collect();
        let enabled: Vec<_> = crate::tools::NAMES
            .into_iter()
            .filter(|&s| matches!(self.paths.get(s), Some(Program::Embedded(_))))
            .collect();
        json!({"version":1,"enabled":enabled,"shells":shells,"preferred":preferred.iter().find(|s|shells.contains(s)),
            "python":(["python3","python","py"].into_iter().find(|s|self.paths.contains_key(*s)))})
    }
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            self.slots.acquire_many(self.limit as u32),
        )
        .await;
    }
    pub fn scope(&self) -> CancellationToken {
        self.cancel.child_token()
    }
    pub fn contains_job(&self, id: &str) -> bool {
        self.jobs.lock().contains_key(id)
    }
    pub async fn dispatch(&self, tool: &str, args: &Value) -> Result<Value> {
        self.dispatch_scoped(tool, args, &self.cancel).await
    }
    pub async fn dispatch_scoped(
        &self,
        tool: &str,
        args: &Value,
        scope: &CancellationToken,
    ) -> Result<Value> {
        ensure!(!scope.is_cancelled(), "任务授权已撤销");
        if matches!(tool, "query_job" | "cancel_job") {
            let id = args["job_id"].as_str().context("job_id 缺失")?;
            let job = self.jobs.lock().get(id).cloned().context("job 不存在")?;
            if tool == "cancel_job" {
                job.stop.cancel();
                job.wait().await;
            }
            return job.snapshot(self.max, args.get("cursor"), false);
        }
        ensure!(matches!(tool, "exec" | "start_job"), "unknown tool");
        if args.get("mode").is_some_and(|v| {
            v != "current" && !context()["modes"].as_array().is_some_and(|m| m.contains(v))
        }) {
            return Ok(
                json!({"ok":false,"error_code":"mode_unavailable","error":"当前权限与请求的执行模式不匹配"}),
            );
        }
        let foreground = tool == "exec";
        let argv = split(&args["command"])?;
        let Some(exe) = self.paths.get(&norm(&argv[0])) else {
            bail!("命令不在白名单：{}", argv[0]);
        };
        let limit = timeout(&args["timeout"])
            .map_err(anyhow::Error::msg)?
            .or(foreground.then_some(self.default_timeout));
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            return Ok(
                json!({"ok":false,"error_code":"concurrency_limit","active":self.limit,"limit":self.limit,"error":"已达到并发上限"}),
            );
        };
        ensure!(!self.cancel.is_cancelled(), "executor stopped");
        // Anonymous files avoid waiting for pipe EOF from grandchildren.
        let out = tempfile::tempfile()?;
        let err = tempfile::tempfile()?;
        let start = Instant::now();
        let mut command = match exe {
            Program::Embedded(name) => crate::tools::get()
                .context("内置工具不可用")?
                .command(name)?,
            Program::External(path) => Command::new(path),
        };
        command
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(out.try_clone()?)
            .stderr(err.try_clone()?)
            .kill_on_drop(true);
        for name in [
            "ADMIN_PASSWORD",
            "CONTROL_TOKEN",
            "RESEND_API_KEY",
            "REMOTE_TOKEN",
        ] {
            command.env_remove(name);
        }
        #[cfg(unix)]
        command.process_group(0);
        let child = command.spawn()?;
        let pid = child.id().context("missing process id")?;
        let (tx, state) = watch::channel(State {
            status: "running",
            exit: None,
            elapsed: Duration::ZERO,
        });
        let stop = scope.child_token();
        let job = Arc::new(Job {
            id: new_id("job"),
            pid,
            start,
            out,
            err,
            state,
            stop: stop.clone(),
        });
        tokio::spawn(async move {
            let state = watch_child(child, stop, limit, start).await;
            drop(slot);
            tx.send_replace(state);
        });
        if foreground {
            job.wait().await;
            return job.snapshot(self.max, None, true);
        }
        let reply = json!({"ok":true,"job_id":job.id,"pid":pid,"status":"running"});
        let mut jobs = self.jobs.lock();
        if jobs.len() >= 128
            && let Some(id) = jobs
                .values()
                .filter(|j| j.state.borrow().status != "running")
                .min_by_key(|j| j.start)
                .map(|j| j.id.clone())
        {
            jobs.remove(&id);
        }
        jobs.insert(job.id.clone(), job);
        Ok(reply)
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn bound_argv_only() {
        let e = Executor::new(&Config {
            allowlist: Some(vec!["echo".into()]),
            ..Config::default()
        });
        let data = e
            .dispatch("exec", &json!({"command":["echo","$HOME && * 你好"]}))
            .await
            .unwrap();
        assert_eq!(data["stdout"], "$HOME && * 你好\n");
        assert!(
            e.dispatch("exec", &json!({"command":["/tmp/echo","hi"]}))
                .await
                .is_err()
        );
        let empty = Executor::new(&Config {
            allowlist: Some(vec![]),
            ..Config::default()
        });
        assert!(empty.paths.is_empty());
    }
    #[tokio::test]
    async fn timeout_and_cancel() {
        let e = Executor::new(&Config::default());
        let args = json!({"command":["sleep","5"],"timeout":0.025});
        assert_eq!(e.dispatch("exec", &args).await.unwrap()["timed_out"], true);
        let job = e
            .dispatch("start_job", &json!({"command":["sleep","5"]}))
            .await
            .unwrap();
        assert_eq!(
            e.dispatch("cancel_job", &job).await.unwrap()["status"],
            "cancelled"
        );
        e.shutdown().await;
    }
}
