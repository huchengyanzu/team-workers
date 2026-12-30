use crate::{
    config::Config,
    exec::{self, Executor},
    transfer::digest,
};
use anyhow::{Context, Result, ensure};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use sysinfo::{Disks, Networks, System};
use tw_protocol::{VERSION, recipe_json, sha256, valid_digest};

pub fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub fn catalog(cfg: &Config) -> Value {
    let mut out = json!({});
    let Some(entries) = cfg
        .extra
        .get("recipes")
        .and_then(Value::as_object)
        .filter(|m| m.len() <= 64)
    else {
        return out;
    };
    for (name, entry) in entries {
        if !valid_name(name)
            || name == "health"
            || !entry.as_object().is_some_and(|m| {
                m.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "command" | "version" | "timeout" | "script_sha256" | "repeatable"
                    )
                })
            })
        {
            continue;
        }
        let Some(cmd) = entry["command"].as_array().filter(|a| {
            !a.is_empty()
                && a.iter()
                    .all(|v| v.as_str().is_some_and(|s| !s.contains('\0')))
        }) else {
            continue;
        };
        let Some(version) = entry
            .get("version")
            .map_or(Some("1"), Value::as_str)
            .filter(|s| valid_name(s))
        else {
            continue;
        };
        let Some(limit) = entry
            .get("timeout")
            .map_or(Some(3600), Value::as_u64)
            .filter(|n| (1..=86400).contains(n))
        else {
            continue;
        };
        let mut spec = json!({"version":version,"digest":sha256(recipe_json(entry)),"timeout":limit,"repeatable":entry["repeatable"]==true});
        if let Some(checks) = entry["script_sha256"].as_object().filter(|m| m.len() == 1)
            && let Some((path, hash)) = checks.iter().next()
            && Path::new(path).is_absolute()
            && cmd.iter().any(|v| v == path)
            && hash.as_str().is_some_and(valid_digest)
        {
            spec["artifact"] = json!({"path":path,"sha256":hash});
        }
        out[name] = spec;
    }
    out
}

pub fn recipe(cfg: &Config, args: &Value) -> Result<Value> {
    let missing = "本地任务模板已变更或校验失败";
    let name = args["recipe"].as_str().context(missing)?;
    let specs = catalog(cfg);
    let spec = specs.get(name).context(missing)?;
    ensure!(spec["digest"] == args["digest"], missing);
    let entry = &cfg.extra["recipes"][name];
    if let Some(raw) = entry.get("script_sha256") {
        let map = raw.as_object().filter(|m| !m.is_empty()).context(missing)?;
        for (filename, hash) in map {
            let path = Path::new(filename);
            ensure!(
                path.is_absolute()
                    && path.symlink_metadata()?.is_file()
                    && entry["command"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|v| v == filename),
                missing
            );
            ensure!(digest(std::fs::File::open(path)?)? == *hash, missing);
        }
    }
    Ok(json!({"command":entry["command"],"timeout":spec["timeout"],"mode":"current"}))
}

#[derive(Default)]
pub struct Sampler {
    system: System,
    network: Networks,
    last: Option<Instant>,
    cached: Value,
}

impl Sampler {
    pub async fn collect(s: &Arc<Mutex<Self>>) -> Value {
        let s = s.clone();
        tokio::task::spawn_blocking(move || s.lock().sample())
            .await
            .unwrap_or_else(|_| json!({}))
    }
    fn sample(&mut self) -> Value {
        if self.last.is_some_and(|t| t.elapsed().as_secs() < 3) {
            return self.cached.clone();
        }
        self.system.refresh_memory();
        self.system.refresh_cpu_usage();
        self.network.refresh(true);
        let total = self.system.total_memory();
        let available = self.system.available_memory();
        let mut health = json!({"sampled_at":timestamp(),"memory_total_bytes":total,"memory_available_bytes":available,
            "memory_percent":100.0*total.saturating_sub(available) as f64/total.max(1) as f64});
        if let Some(last) = self.last {
            health["cpu_percent"] = json!(self.system.global_cpu_usage());
            let dt = last.elapsed().as_secs_f64();
            let (mut rx, mut tx) = (0, 0);
            for (_, n) in &self.network {
                rx += n.received();
                tx += n.transmitted();
            }
            health["rx_bytes_sec"] = json!((rx as f64 / dt).round());
            health["tx_bytes_sec"] = json!((tx as f64 / dt).round());
        } else {
            health["cpu_warming"] = json!(true);
            health["network_warming"] = json!(true);
        }
        self.last = Some(Instant::now());
        let disks = Disks::new_with_refreshed_list();
        if let Some(home) = std::env::home_dir()
            && let Some(d) = disks
                .list()
                .iter()
                .filter(|d| home.starts_with(d.mount_point()))
                .max_by_key(|d| d.mount_point().components().count())
        {
            health["disk_free_bytes"] = json!(d.available_space());
            health["disk_total_bytes"] = json!(d.total_space());
        }
        let has = |name: &str| {
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|p| {
                p.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
                    .is_file()
            })
        };
        let platform = match std::env::consts::OS {
            "macos" => "Darwin",
            "windows" => "Windows",
            "linux" => "Linux",
            s => s,
        };
        let mut info = json!({"client_version":VERSION,"engine":"rust","transfer_version":1,
            "platform":platform,"arch":System::cpu_arch(),"hostname":System::host_name(),"cpu_count":self.system.cpus().len(),
            "execution":exec::context(),"health":health,"dependencies":{"Python":has("python3")||has("python"),
                "Git":has("git"),"Node.js":has("node"),"Shell":has("sh")}});
        if let Some(bundle) = crate::tools::get() {
            info["bundled"] = bundle.versions.clone();
            info["dependencies"]["Python"] = json!(true);
            info["dependencies"]["Node.js"] = json!(true);
        }
        if let Some(n) = health["disk_free_bytes"].as_u64() {
            info["disk_free_gb"] = json!((n as f64 / 107374182.4).round() / 10.0);
        }
        self.cached = info.clone();
        info
    }
}

pub async fn heartbeat(s: &Arc<Mutex<Sampler>>, cfg: &Config, executor: &Executor) -> Value {
    let mut info = Sampler::collect(s).await;
    if !cfg.platform.is_empty() {
        info["label"] = json!(cfg.platform);
    }
    info["cli"] = executor.cli();
    info["recipes"] = catalog(cfg);
    info["file_jobs"] = json!(1);
    info["file_protocol"] = json!(2);
    info["file_p2p"] = json!(true);
    if crate::peer::quic_enabled() {
        info["file_quic"] = json!(1);
    }
    info
}
