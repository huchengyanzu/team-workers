//! Local rules for nodes with an existing audit_only or enforce policy.
//! Approval tokens bind one request, never a command prefix or just the tool.
use crate::{
    config::{Config, check_parents},
    files::expand,
};
use anyhow::{Context, Result, ensure};
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{DirBuilder, File, OpenOptions},
    io::Write,
    path::Path,
    sync::LazyLock,
    time::{Duration, Instant},
};
use tw_protocol::{epoch, random_bytes, sha256, sorted_json};

const CRITICAL: &[&str] = &[
    "rm -rf",
    "mkfs",
    "dd if=",
    "reboot",
    "shutdown",
    "poweroff",
    "> /dev/",
    "--privileged",
    "chmod 777 /",
    "chown -r",
    "docker rm",
    "docker rmi",
    "docker system prune",
];
const WARN: &[&str] = &[
    "docker start",
    "docker stop",
    "docker restart",
    "docker pull",
    "systemctl start",
    "systemctl stop",
    "systemctl restart",
    "apt install",
    "kill -9",
];
static PIPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(curl|wget)\b[^\n]*\|\s*(ba)?sh\b").unwrap());

pub struct Policy {
    enforce: bool,
    approvals: Mutex<HashMap<String, (String, Instant)>>,
    log: Mutex<File>,
}
pub struct Verdict {
    pub risk: &'static str,
    pub rejection: Option<Value>,
}

fn command(args: &Value) -> String {
    match &args["command"] {
        Value::String(s) => s.clone(),
        Value::Array(v) => v
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

fn risk(tool: &str, args: &Value) -> &'static str {
    match tool {
        "transfer" if !matches!(args["op"].as_str(), Some("read" | "stat" | "scan")) => "yellow",
        "file_write" => "yellow",
        "exec" | "start_job" => {
            let s = command(args).to_lowercase();
            if s.trim().is_empty() || CRITICAL.iter().any(|p| s.contains(p)) || PIPE.is_match(&s) {
                "red"
            } else if WARN.iter().any(|p| s.contains(p)) {
                "yellow"
            } else {
                "green"
            }
        }
        _ => "green",
    }
}

impl Policy {
    pub fn load(cfg: &Config) -> Result<Option<Self>> {
        let mode = cfg
            .extra
            .get("policy_mode")
            .and_then(Value::as_str)
            .unwrap_or("off");
        if matches!(mode, "" | "off") {
            return Ok(None);
        }
        ensure!(
            matches!(mode, "audit_only" | "enforce"),
            "未知的本地安全策略"
        );
        let name = cfg
            .extra
            .get("audit_path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("~/.team-workers/policy-audit.jsonl");
        let path = std::path::absolute(expand(Path::new(name))?)?;
        let mut builder = DirBuilder::new();
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            builder.mode(0o700);
            options
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        builder
            .recursive(true)
            .create(path.parent().context("无效审计目录")?)?;
        check_parents(&path)?;
        if let Ok(meta) = path.symlink_metadata() {
            ensure!(meta.is_file(), "无效审计文件");
        }
        let file = options.append(true).create(true).open(&path)?;
        let m = file.metadata()?;
        ensure!(m.is_file(), "无效审计文件");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                m.uid() == nix::unistd::geteuid().as_raw()
                    && m.nlink() == 1
                    && m.mode() & 0o022 == 0,
                "审计文件所有者或权限异常"
            );
        }
        Ok(Some(Self {
            enforce: mode == "enforce",
            approvals: Mutex::default(),
            log: Mutex::new(file),
        }))
    }

    pub fn check(&self, tool: &str, args: &Value) -> Verdict {
        let risk = risk(tool, args);
        let rejection = match risk {
            "yellow" if self.enforce && args["ack_risk"] != true => Some(
                json!({"ok":false,"error_code":"ack_required","error":"该操作有风险，请确认后设置 ack_risk=true"}),
            ),
            "red" if self.enforce => {
                let mut bound = args.clone();
                if let Some(map) = bound.as_object_mut() {
                    map.remove("confirm_token");
                }
                let hash = sha256(sorted_json(&json!([tool, bound]), false));
                let mut pending = self.approvals.lock();
                pending.retain(|_, (_, start)| start.elapsed() < Duration::from_secs(60));
                if args["confirm_token"]
                    .as_str()
                    .and_then(|token| pending.remove(token))
                    .is_some_and(|(expected, _)| expected == hash)
                {
                    None
                } else if pending.len() >= 256 {
                    Some(
                        json!({"ok":false,"error_code":"policy_denied","error":"等待确认的操作过多"}),
                    )
                } else {
                    let token = hex::encode(random_bytes::<16>());
                    pending.insert(token.clone(), (hash, Instant::now()));
                    let preview = command(args).chars().take(120).collect::<String>();
                    Some(
                        json!({"ok":false,"error_code":"confirm_required","error":"高危操作需二次确认",
                        "confirm_token":token,"preview":format!("高危操作 {preview}"),"expires_at":epoch()+60.}),
                    )
                }
            }
            _ => None,
        };
        Verdict { risk, rejection }
    }

    pub fn audit(
        &self,
        id: &str,
        tool: &str,
        args: &Value,
        verdict: &Verdict,
        result: &Value,
    ) -> Result<()> {
        let action = verdict
            .rejection
            .as_ref()
            .and_then(|v| v["error_code"].as_str())
            .unwrap_or("allow");
        let record = json!({"ts":chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs,false),"task_id":id,
            "tool":tool,"risk":verdict.risk,"action":action,"confirm_used":args["confirm_token"].is_string()&&action=="allow",
            "ok":result["ok"],"error_code":result["error_code"],"duration_ms":result["duration_ms"],"command_hash":&sha256(command(args))[..16]});
        writeln!(self.log.lock(), "{record}")?;
        Ok(())
    }

    pub fn transfer(&self, id: &str, path: &str, read: bool, ack: bool) -> Result<()> {
        let args = json!({"op":if read{"read"}else{"begin"},"path":path,"ack_risk":ack});
        let v = self.check("transfer", &args);
        let result = v.rejection.clone().unwrap_or_else(|| json!({"ok":true}));
        self.audit(id, "transfer", &args, &v, &result)?;
        ensure!(v.rejection.is_none(), "本地策略要求确认写入风险");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_time_approval_is_bound_to_exact_arguments() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg: Config = serde_json::from_value(
            json!({"policy_mode":"enforce","audit_path":tmp.path().join("audit.jsonl")}),
        )
        .unwrap();
        let policy = Policy::load(&cfg).unwrap().unwrap();
        let mut args = json!({"command":["echo","reboot"]});
        let issue = || {
            policy
                .check("exec", &json!({"command":["echo","reboot"]}))
                .rejection
                .unwrap()["confirm_token"]
                .clone()
        };
        args["confirm_token"] = issue();
        assert!(policy.check("start_job", &args).rejection.is_some());
        args["confirm_token"] = issue();
        assert!(policy.check("exec", &args).rejection.is_none());
        assert!(policy.check("exec", &args).rejection.is_some());
        assert!(policy.transfer("test", "path", false, false).is_err());
        assert!(policy.transfer("test", "path", false, true).is_ok());
    }
}
