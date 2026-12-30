//! Offline tools from a pinned, target-specific archive. Never resolve interpreters
//! through the system PATH when a bundled command was selected.
use crate::{config, exec};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};
use tokio::process::Command;
include!(concat!(env!("OUT_DIR"), "/runtime.rs"));

pub const NAMES: [&str; 7] = ["python", "python3", "pip", "pip3", "node", "npm", "npx"];
static BUNDLE: OnceLock<Bundle> = OnceLock::new();

#[derive(Deserialize)]
struct Manifest {
    sha256: String,
    versions: Value,
}
pub struct Bundle {
    pub versions: Value,
    python: PathBuf,
    node: PathBuf,
    npm: PathBuf,
}

pub fn get() -> Option<&'static Bundle> {
    BUNDLE.get()
}

fn install(cache: &Path, shared: bool, data: &[u8], manifest: &Manifest) -> Result<PathBuf> {
    ensure!(
        tw_protocol::valid_digest(&manifest.sha256),
        "无效的内置环境摘要"
    );
    #[cfg(windows)]
    ensure!(!shared, "Windows 不支持容器共享环境");
    let root = cache.join(format!("rust-{}", &manifest.sha256[..24]));
    if !root.try_exists()? {
        ensure!(
            tw_protocol::sha256(data) == manifest.sha256,
            "内置环境校验失败"
        );
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(if shared { 0o755 } else { 0o700 });
        }
        dir.create(cache)?;
        config::check_parents(&root)?;
        let tmp = tempfile::Builder::new()
            .prefix("stage-")
            .tempdir_in(cache)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))?;
        }
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(data));
        archive.set_mask(0o022);
        archive.unpack(tmp.path().canonicalize()?)?;
        #[cfg(unix)]
        if shared {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
        }
        if let Err(err) = fs::rename(tmp.path(), &root)
            && !root.is_dir()
        {
            return Err(err.into());
        }
    }
    ensure!(root.symlink_metadata()?.is_dir(), "无效的内置环境目录");
    config::check_parents(&root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = root.metadata()?;
        ensure!(
            if shared {
                meta.uid() == 0 && meta.mode() & 0o022 == 0
            } else {
                meta.uid() == nix::unistd::geteuid().as_raw() && meta.mode() & 0o077 == 0
            },
            "内置环境目录权限不正确"
        );
    }
    #[cfg(windows)]
    crate::windows::trusted(&root, crate::windows::Access::Private)?;
    Ok(root)
}

pub fn init() -> Result<()> {
    let Some((data, raw)) = PAYLOAD else {
        return Ok(());
    };
    let manifest: Manifest = serde_json::from_str(raw)?;
    let shared =
        cfg!(target_os = "linux") && env::var_os("TW_NAS_RUNTIME").is_some_and(|s| s == "1");
    let cache = if shared {
        PathBuf::from("/opt/team-workers/runtimes")
    } else {
        config::default_path()?.with_file_name("runtimes")
    };
    let root = install(&cache, shared, data, &manifest)?;
    let python = root.join(if cfg!(windows) {
        "python/python.exe"
    } else {
        "python/bin/python3"
    });
    let node = root.join(if cfg!(windows) {
        "node/node.exe"
    } else {
        "node/bin/node"
    });
    let npm = root.join(if cfg!(windows) {
        "node/node_modules/npm/bin"
    } else {
        "node/lib/node_modules/npm/bin"
    });
    for exe in [&python, &node] {
        ensure!(
            exec::approved(exe).is_some(),
            "内置程序缺失或路径不可信 {}",
            exe.display()
        );
    }
    for name in ["npm-cli.js", "npx-cli.js"] {
        let script = npm.join(name);
        config::check_parents(&script)?;
        ensure!(
            script.symlink_metadata()?.is_file(),
            "内置工具 {} 缺失",
            name
        );
    }
    BUNDLE
        .set(Bundle {
            versions: manifest.versions,
            python,
            node,
            npm,
        })
        .map_err(|_| anyhow::anyhow!("工具已加载"))
}

impl Bundle {
    pub fn command(&self, name: &str) -> Result<Command> {
        let mut cmd = match name {
            "python" | "python3" => Command::new(&self.python),
            "pip" | "pip3" => {
                let mut cmd = Command::new(&self.python);
                cmd.args(["-P", "-m", "pip"]);
                cmd
            }
            "node" => Command::new(&self.node),
            "npm" | "npx" => {
                let mut cmd = Command::new(&self.node);
                cmd.arg(self.npm.join(format!("{name}-cli.js")));
                cmd
            }
            _ => anyhow::bail!("未知的内置命令"),
        };
        let mut paths = vec![
            self.python.parent().unwrap().to_owned(),
            self.node.parent().unwrap().to_owned(),
        ];
        if let Some(path) = env::var_os("PATH") {
            paths.extend(env::split_paths(&path).filter(|p| p.is_absolute()));
        }
        cmd.env("PATH", env::join_paths(paths)?)
            .env("PIP_DISABLE_PIP_VERSION_CHECK", "1")
            .env("NPM_CONFIG_UPDATE_NOTIFIER", "false");
        for key in [
            "PYTHONHOME",
            "PYTHONPATH",
            "VIRTUAL_ENV",
            "NODE_PATH",
            "NODE_OPTIONS",
        ] {
            cmd.env_remove(key);
        }
        Ok(cmd)
    }

    pub async fn check(&self) -> Result<Value> {
        async fn run(cmd: &mut Command) -> Result<String> {
            let o = tokio::time::timeout(
                std::time::Duration::from_secs(90),
                cmd.kill_on_drop(true).output(),
            )
            .await??;
            ensure!(
                o.status.success(),
                "自检失败 {}",
                String::from_utf8_lossy(&o.stderr)
            );
            Ok(String::from_utf8(o.stdout)?.trim().to_owned())
        }
        let mut result = json!({});
        for name in NAMES {
            let text = run(self.command(name)?.arg("--version"))
                .await
                .with_context(|| format!("检查 {name}"))?;
            result[name] = json!(text.split(" from ").next().unwrap());
        }
        ensure!(
            result["python"]
                == format!("Python {}", self.versions["python"].as_str().unwrap_or(""))
                && result["node"] == format!("v{}", self.versions["node"].as_str().unwrap_or("")),
            "解释器版本与清单不符"
        );
        run(self
            .command("python")?
            .args(["-I", "-c", "import ssl,sqlite3,venv,ctypes"]))
        .await?;
        let tmp = tempfile::tempdir()?;
        run(self
            .command("python")?
            .args(["-I", "-m", "venv"])
            .arg(tmp.path()))
        .await?;
        let py = tmp.path().join(if cfg!(windows) {
            "Scripts/python.exe"
        } else {
            "bin/python"
        });
        let text = run(Command::new(py).args(["-I", "-m", "pip", "--version"])).await?;
        result["venv"] = json!(text.split(" from ").next().unwrap());
        Ok(result)
    }
}
