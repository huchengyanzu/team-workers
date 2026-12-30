use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub server_url: String,
    pub device_id: String,
    pub key: String,
    pub platform: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowlist: Option<Vec<String>>,
    pub allowed_roots: Vec<PathBuf>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

pub fn default_path() -> Result<PathBuf> {
    let home = std::env::home_dir().context("无法确定用户主目录")?;
    let parent = if cfg!(target_os = "macos") {
        "Library/Application Support/team-workers"
    } else if cfg!(windows) {
        "AppData/Local/team-workers"
    } else {
        ".local/share/team-workers"
    };
    Ok(home.join(parent).join("device.json"))
}

#[cfg(unix)]
pub fn check_parents(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let uid = nix::unistd::geteuid().as_raw();
    let trusted = |u| u == 0 || u == uid;
    let parent = path.parent().context("路径缺少父目录")?;
    let resolved = parent.canonicalize()?;
    for dir in parent.ancestors().chain(resolved.ancestors()) {
        let m = dir.metadata()?;
        ensure!(
            trusted(m.uid())
                && trusted(dir.symlink_metadata()?.uid())
                && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0),
            "不可信的父目录 {}",
            dir.display()
        );
    }
    Ok(())
}
#[cfg(windows)]
pub fn check_parents(path: &Path) -> Result<()> {
    for dir in path.ancestors().skip(1) {
        crate::windows::trusted(dir, crate::windows::Access::Parent)?;
    }
    Ok(())
}

fn check_dir(path: &Path) -> Result<()> {
    check_parents(path)?;
    let m = path
        .parent()
        .context("配置文件应位于私有目录")?
        .symlink_metadata()?;
    ensure!(m.is_dir(), "配置目录不能是符号链接");
    #[cfg(windows)]
    crate::windows::trusted(
        path.parent().context("缺少父目录")?,
        crate::windows::Access::Private,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            m.uid() == nix::unistd::geteuid().as_raw() && m.mode() & 0o077 == 0,
            "请将配置放入当前用户独占的目录（权限 700）"
        );
    }
    Ok(())
}

impl Config {
    pub(crate) fn read_private(path: &Path) -> Result<Option<Vec<u8>>> {
        if !path.try_exists()? && path.symlink_metadata().is_err() {
            return Ok(None);
        }
        check_dir(path)?;
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= 1024 * 1024,
            "需要小于 1 MiB 的普通配置文件"
        );
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            crate::windows::trusted(path, crate::windows::Access::Private)?;
            options.custom_flags(0x00200000);
        }
        let file = options.open(path)?;
        #[cfg(windows)]
        crate::windows::private_file(&file)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = file.metadata()?;
            ensure!(
                m.is_file()
                    && m.uid() == nix::unistd::geteuid().as_raw()
                    && m.nlink() == 1
                    && m.dev() == meta.dev()
                    && m.ino() == meta.ino()
                    && m.mode() & 0o077 == 0,
                "配置须为当前用户独占的普通文件（权限 600）"
            );
        }
        let mut raw = Vec::new();
        file.take(1024 * 1024 + 1).read_to_end(&mut raw)?;
        Ok(Some(raw))
    }
    pub fn load(path: &Path) -> Result<Self> {
        let Some(raw) = Self::read_private(path)? else {
            return Ok(Self::default());
        };
        let cfg: Self = serde_json::from_slice(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw))
            .map_err(|_| anyhow::anyhow!("配置 JSON 无效"))?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn lan_mode(&self) -> &str {
        self.extra
            .get("lan_mode")
            .and_then(Value::as_str)
            .unwrap_or("hub")
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.lan_mode(), "hub" | "lan" | "auto"),
            "无效连接模式"
        );
        ensure!(
            self.lan_mode() != "auto" || self.configured(),
            "自动模式需要完整的 Hub 配置"
        );
        if self.lan_mode() != "hub" {
            ensure!(
                !self.device_id.is_empty()
                    && self
                        .device_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
                "无效的局域网设备 ID"
            );
        }
        ensure!(
            self.extra
                .get("policy_mode")
                .is_none_or(|v| matches!(v.as_str(), Some("" | "off" | "audit_only" | "enforce"))),
            "未知的本地安全策略"
        );
        ensure!(
            self.extra.get("host_root").is_none_or(|v| v.is_null()
                || v.as_str()
                    .is_some_and(|s| s.is_empty() || cfg!(unix) && Path::new(s).is_absolute())),
            "host_root 需要使用 Unix 绝对路径"
        );
        ensure!(
            self.extra
                .get("audit_path")
                .is_none_or(|v| v.is_string() || v.is_null()),
            "审计文件路径无效"
        );
        if !self.server_url.is_empty() {
            let url = Url::parse(&self.server_url).context("server_url 无效")?;
            ensure!(
                matches!(url.scheme(), "ws" | "wss")
                    && url.has_host()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "请填写 ws:// 或 wss:// 服务器地址"
            );
            ensure!(
                url.scheme() == "wss"
                    || matches!(url.host(), Some(url::Host::Domain("localhost")))
                    || matches!(url.host(),Some(url::Host::Ipv4(ip)) if ip.is_loopback())
                    || matches!(url.host(),Some(url::Host::Ipv6(ip)) if ip.is_loopback()),
                "非回环地址请使用 wss://，避免明文发送设备私钥"
            );
        }
        ensure!(
            self.device_id.len() <= 128 && self.key.len() <= 512,
            "设备凭证长度无效"
        );
        ensure!(
            self.allowed_roots.iter().all(|p| !p.as_os_str().is_empty()),
            "允许目录不能为空字符串"
        );
        Ok(())
    }
    pub fn files(&self) -> Result<tw_files::files::Files> {
        tw_files::files::Files::configured(
            &self.allowed_roots,
            self.extra.get("host_root").and_then(Value::as_str),
        )
    }
    pub fn configured(&self) -> bool {
        !self.server_url.is_empty() && !self.device_id.is_empty() && !self.key.is_empty()
    }
    pub fn command_names(&self) -> Vec<String> {
        if let Some(names) = &self.allowlist {
            return names.clone();
        }
        if self.lan_mode() == "lan" && !self.configured() {
            return Vec::new();
        }
        let defaults = if cfg!(windows) {
            "whoami,hostname,ipconfig,tasklist,where"
        } else {
            "echo,sleep,ls,pwd,whoami,cat,false,true"
        };
        std::env::var("EXEC_ALLOWLIST")
            .unwrap_or_else(|_| defaults.to_owned())
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    }
    pub fn public(&self) -> Value {
        // A paired device with no explicit list uses the platform/environment defaults.
        // Only a fresh bundled install suggests tools in the local review form.
        let names = if self.configured() {
            self.command_names()
        } else {
            self.allowlist.clone().unwrap_or_default()
        };
        json!({"server_url":self.server_url,"device_id":self.device_id,"platform":self.platform,
            "display_name":self.display_name,"configured":self.configured() || self.lan_mode()=="lan","lan_mode":self.lan_mode(),"key_masked":if self.key.is_empty(){""}else{"********"},
            "allowlist":names,"allowed_roots":self.allowed_roots,"new_install_with_tools":crate::tools::get().is_some() && self.allowlist.is_none() && !self.configured() && self.device_id.is_empty() && self.key.is_empty()})
    }
    pub fn updated(&self, body: &Value) -> Result<Self> {
        let mut raw = serde_json::to_value(self)?;
        for k in ["server_url", "device_id", "platform", "display_name"] {
            if let Some(v) = body.get(k) {
                raw[k] = json!(v.as_str().context("配置参数格式错误")?.trim());
            }
        }
        for (key, limit) in [("allowlist", 64), ("allowed_roots", 32)] {
            if let Some(v) = body.get(key) {
                let values = v.as_array().context("请填写列表")?;
                ensure!(
                    values.len() <= limit
                        && values.iter().all(|v| v
                            .as_str()
                            .is_some_and(|s| !s.trim().is_empty() && s.len() <= 4096)),
                    "配置列表格式错误或条目过多"
                );
                raw[key] = v.clone();
            }
        }
        if raw["server_url"] != self.server_url
            && (!self.key.is_empty() || !self.server_url.is_empty())
        {
            raw["key"] = json!("");
            // Keep the owner able to finish the two-step Hub address change.
            if self.lan_mode() == "auto" {
                raw["lan_mode"] = json!("hub");
            }
        } else if let Some(key) = body
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            raw["key"] = json!(key.trim());
        }
        let next: Self = serde_json::from_value(raw)?;
        next.validate()?;
        Ok(next)
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        Self::save_private(path, self)
    }
    pub(crate) fn save_private(path: &Path, data: &impl Serialize) -> Result<()> {
        let parent = path.parent().context("需要配置目录")?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
        check_dir(path)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(windows)]
        crate::windows::trusted(tmp.path(), crate::windows::Access::Private)?;
        tmp.write_all(&serde_json::to_vec_pretty(data)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pairing_form_displays_the_active_allowlist() {
        let mut cfg = Config::default();
        assert_eq!(cfg.public()["allowlist"], json!([]));
        cfg.server_url = "ws://localhost/ws".into();
        cfg.key = "private".into();
        cfg.device_id = "dev-1".into();
        assert_eq!(cfg.public()["allowlist"], json!(cfg.command_names()));
        cfg.allowlist = Some(Vec::new());
        assert!(cfg.command_names().is_empty());
        assert_eq!(cfg.public()["allowlist"], json!([]));
    }

    #[test]
    fn cannot_forward_key_to_a_new_origin() {
        let old = Config {
            key: "private".into(),
            server_url: "wss://old.test/ws".into(),
            ..Config::default()
        };
        let new = old
            .updated(&json!({"server_url":"wss://new.test","key":"private"}))
            .unwrap();
        assert!(new.key.is_empty());
        assert!(!old.public().to_string().contains("private"));
        assert!(
            old.updated(&json!({"server_url":"ws://public.example"}))
                .is_err()
        );
    }
    #[test]
    fn host_policy_is_never_silently_dropped() {
        let cfg: Config = serde_json::from_value(json!({"policy_mode":"strict"})).unwrap();
        assert!(cfg.validate().is_err());
    }
}
