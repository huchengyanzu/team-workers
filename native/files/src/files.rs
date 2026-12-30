//! Resolve each operation relative to an open directory handle. A renamed or
//! swapped parent must never turn a checked path into ambient access.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use cap_std::{
    ambient_authority,
    fs::{Dir, File, Metadata, MetadataExt, OpenOptions, OpenOptionsExt},
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::{BinaryHeap, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    io::{ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tw_protocol::{new_id, valid_digest};

const MAX: usize = 8 * 1024 * 1024;

pub struct Files {
    mapped: Option<PathBuf>,
    roots: Vec<(PathBuf, Arc<Dir>)>,
    locks: [Mutex<()>; 64],
}

#[derive(Clone)]
pub struct Target {
    pub root: Arc<Dir>,
    pub rel: PathBuf,
    pub absolute: PathBuf,
}

pub fn expand(p: &Path) -> Result<PathBuf> {
    if let Ok(tail) = p.strip_prefix("~") {
        return Ok(std::env::home_dir().context("home unavailable")?.join(tail));
    }
    #[cfg(target_os = "macos")]
    for alias in ["/tmp", "/var"] {
        if let Ok(tail) = p.strip_prefix(alias) {
            let real = PathBuf::from(format!("/private{alias}"));
            if Path::new(alias).canonicalize().ok() == Some(real.clone()) {
                return Ok(real.join(tail));
            }
        }
    }
    Ok(p.to_owned())
}

pub fn staging(name: &str) -> bool {
    name.strip_prefix(".tw-")
        .and_then(|s| s.strip_suffix(".part"))
        .is_some_and(valid_digest)
        || name.starts_with('.')
            && name
                .strip_suffix(".tw-part")
                .and_then(|s| s.rsplit_once('.'))
                .is_some_and(|(_, digest)| valid_digest(digest))
}

pub fn check_name(name: &str) -> Result<()> {
    let base = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (base.starts_with("LPT") || base.starts_with("COM"))
        && base.chars().count() == 4
        && base
            .chars()
            .last()
            .is_some_and(|c| "0123456789¹²³".contains(c));
    ensure!(
        !name.is_empty()
            && !name.ends_with(['.', ' '])
            && !name.chars().any(|c| c < ' ' || "<>:\"/\\|?*".contains(c))
            && !reserved
            && !staging(name),
        "unsupported path component"
    );
    Ok(())
}

pub fn kind(m: &Metadata) -> &'static str {
    #[cfg(windows)]
    if m.file_attributes() & 0x400 != 0 || m.is_file() && cap_fs_ext::MetadataExt::nlink(m) != 1 {
        return "blocked";
    }
    #[cfg(unix)]
    if m.is_file() && m.nlink() != 1 {
        return "blocked";
    }
    if m.is_dir() {
        "dir"
    } else if m.is_file() {
        "file"
    } else {
        "blocked"
    }
}

#[cfg(unix)]
pub fn version(m: &Metadata) -> String {
    let ns = m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128;
    format!("{}:{}:{}:{ns}", m.dev(), m.ino(), m.len())
}
#[cfg(windows)]
pub fn version(m: &Metadata) -> String {
    // All callers use metadata from an open handle, including Dir::symlink_metadata.
    format!(
        "{}:{}:{}:{}",
        cap_fs_ext::MetadataExt::dev(m),
        cap_fs_ext::MetadataExt::ino(m),
        m.len(),
        m.last_write_time()
    )
}

pub fn metadata(dir: &Dir, p: &Path) -> Result<Option<Metadata>> {
    match dir.symlink_metadata(p) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn private_file(dir: &Dir, name: &Path, create: bool, write: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(write).create_new(create);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    #[cfg(windows)]
    opts.custom_flags(0x00200000);
    if !create {
        ensure!(
            metadata(dir, name)?.is_some_and(|m| kind(&m) == "file"),
            "expected a regular, unlinked file"
        );
    }
    let file = dir.open_with(name, &opts)?;
    let m = file.metadata()?;
    ensure!(
        kind(&m) == "file"
            && metadata(dir, name)?
                .is_some_and(|entry| kind(&entry) == "file" && version(&m) == version(&entry)),
        "file changed"
    );
    Ok(file)
}

pub fn publish(dir: &Dir, part: &Path, dest: &Path, overwrite: bool) -> Result<()> {
    if overwrite {
        dir.rename(part, dir, dest)?;
    } else {
        dir.hard_link(part, dir, dest)?;
        dir.remove_file(part)?;
    }
    Ok(())
}

// Windows canonicalize() uses extended-length paths. Compare roots and wire
// paths in the same notation, while keeping the actual directory handle open
// on the canonical path. Never canonicalize an untrusted destination.
#[cfg(windows)]
fn windows_path(path: PathBuf) -> Result<PathBuf> {
    use std::path::Prefix;
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        ensure!(!path.has_root(), "specify a drive for absolute paths");
        return Ok(path);
    };
    ensure!(path.is_absolute(), "drive-relative paths are unsupported");
    match prefix.kind() {
        Prefix::VerbatimDisk(_) => Ok(PathBuf::from(
            path.to_str()
                .and_then(|s| s.strip_prefix(r"\\?\"))
                .context("invalid drive path")?,
        )),
        Prefix::VerbatimUNC(_, _) => {
            let tail = path
                .to_str()
                .and_then(|s| s.strip_prefix(r"\\?\UNC\"))
                .context("invalid UNC path")?;
            Ok(PathBuf::from(format!(r"\\{tail}")))
        }
        Prefix::Disk(_) | Prefix::UNC(_, _) => Ok(path),
        _ => bail!("unsupported device path"),
    }
}

fn mapped_path(root: &Path, path: &Path) -> PathBuf {
    if path.starts_with(root) {
        path.to_path_buf()
    } else {
        root.join(path.strip_prefix("/").unwrap_or(path))
    }
}
impl Files {
    pub fn configured(allowed_roots: &[PathBuf], host_root: Option<&str>) -> Result<Self> {
        let Some(root) = host_root.filter(|s| !s.is_empty()) else {
            return Self::new(allowed_roots);
        };
        let root = expand(Path::new(root))?;
        ensure!(
            root.is_absolute() && root.canonicalize()? == root && root.is_dir(),
            "无效的宿主文件根目录"
        );
        let mut paths = Vec::new();
        for path in allowed_roots {
            let path = mapped_path(&root, &expand(path)?);
            let real = path.canonicalize()?;
            ensure!(real.starts_with(&root), "允许目录超出宿主映射");
            paths.push(real);
        }
        if paths.is_empty() {
            paths.push(root.clone());
        }
        let mut files = Self::new(&paths)?;
        files.mapped = Some(root);
        Ok(files)
    }
    pub fn new(paths: &[PathBuf]) -> Result<Self> {
        let mut roots = Vec::new();
        for path in paths {
            let real = expand(path)?.canonicalize().context("允许目录不存在")?;
            let dir = Dir::open_ambient_dir(&real, ambient_authority())?;
            #[cfg(windows)]
            let real = windows_path(real)?;
            roots.push((real, Arc::new(dir)));
        }
        Ok(Self {
            mapped: None,
            roots,
            locks: std::array::from_fn(|_| Mutex::new(())),
        })
    }
    pub fn resolve(&self, path: &str) -> Result<Target> {
        ensure!(!path.is_empty(), "路径为空");
        let raw = expand(Path::new(path))?;
        #[cfg(windows)]
        let raw = windows_path(raw)?;
        ensure!(
            !raw.components().any(|p| p == Component::ParentDir),
            "folder path contains .."
        );
        let base = if let Some((root, _)) = self.roots.first() {
            root.clone()
        } else {
            std::env::current_dir()?
        };
        let absolute = if let Some(root) = &self.mapped {
            mapped_path(root, &raw)
        } else if raw.is_absolute() {
            raw
        } else {
            base.join(raw)
        };
        let (root, dir) = if self.roots.is_empty() {
            // Legacy empty allowed_roots means all local files. Restrict the
            // handle to this volume even in that mode.
            #[cfg(windows)]
            ensure!(
                matches!(absolute.components().next(),
                Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_))),
                "network shares must be configured explicitly"
            );
            let volume = absolute
                .ancestors()
                .last()
                .context("无效的根目录")?
                .to_path_buf();
            let dir = Arc::new(Dir::open_ambient_dir(&volume, ambient_authority())?);
            (volume, dir)
        } else {
            self.roots
                .iter()
                .filter(|(r, _)| absolute.starts_with(r))
                .max_by_key(|(p, _)| p.components().count())
                .cloned()
                .context("路径不在允许目录内")?
        };
        let mut rel = PathBuf::new();
        for component in absolute.strip_prefix(&root)?.components() {
            match component {
                Component::Normal(name) => {
                    #[cfg(windows)]
                    check_name(name.to_str().context("unsupported path")?)?;
                    rel.push(name);
                    if let Some(m) = metadata(&dir, &rel)? {
                        ensure!(kind(&m) != "blocked", "拒绝符号链接、硬链接或特殊文件");
                    }
                }
                Component::CurDir => {}
                _ => bail!("invalid path component"),
            }
        }
        if rel.as_os_str().is_empty() {
            rel.push(".");
        }
        Ok(Target {
            root: dir,
            rel,
            absolute,
        })
    }
    pub fn lock(&self, path: &Path) -> parking_lot::MutexGuard<'_, ()> {
        let mut state = DefaultHasher::new();
        path.hash(&mut state);
        self.locks[state.finish() as usize % self.locks.len()].lock()
    }
    pub fn dispatch(&self, tool: &str, args: &Value) -> Result<Value> {
        let path = args["path"].as_str().context("路径为空")?;
        let mut target = self.resolve(path)?;
        if tool == "transfer"
            && (args.get("relative").is_some()
                || matches!(args["op"].as_str(), Some("scan" | "mkdir")))
        {
            let rel = args["relative"].as_str().context("missing relative path")?;
            ensure!(
                !rel.is_empty() || matches!(args["op"].as_str(), Some("scan" | "mkdir")),
                "missing relative path"
            );
            ensure!(
                target.absolute.file_name().is_some(),
                "select a project folder"
            );
            target = target.child(rel)?;
        }
        let _lock = self.lock(&target.absolute);
        let mut result = match tool {
            "file_read" => target.read()?,
            "file_write" => target.write(args)?,
            "file_list" => target.list(args, false)?,
            "transfer" => crate::transfer::step(&target, args)?,
            _ => bail!("unknown file tool"),
        };
        result["ok"] = json!(true);
        Ok(result)
    }
}

impl Target {
    pub fn child(&self, rel: &str) -> Result<Self> {
        let mut target = self.clone();
        if rel.is_empty() {
            return Ok(target);
        }
        for name in rel.split('/') {
            check_name(name)?;
            target.rel.push(name);
            target.absolute.push(name);
            if let Some(m) = target.meta()? {
                ensure!(kind(&m) != "blocked", "unsupported link or special file");
            }
        }
        Ok(target)
    }
    pub fn meta(&self) -> Result<Option<Metadata>> {
        metadata(&self.root, &self.rel)
    }
    pub fn open(&self) -> Result<File> {
        private_file(&self.root, &self.rel, false, false)
    }
    pub fn parent(&self) -> Result<Dir> {
        let p = self.rel.parent().context("missing file name")?;
        if p.as_os_str().is_empty() {
            return Ok(self.root.try_clone()?);
        }
        self.root.create_dir_all(p)?;
        Ok(self.root.open_dir(p)?)
    }
    pub fn name(&self) -> Result<&Path> {
        Ok(Path::new(
            self.rel.file_name().context("invalid destination")?,
        ))
    }
    fn read(&self) -> Result<Value> {
        let file = self.open()?;
        ensure!(file.metadata()?.len() <= MAX as u64, "文件超过 8 MiB 上限");
        let mut data = Vec::new();
        file.take(MAX as u64 + 1).read_to_end(&mut data)?;
        ensure!(data.len() <= MAX, "文件超过 8 MiB 上限");
        Ok(
            json!({"path":self.absolute,"size":data.len(),"encoding":"base64","content":STANDARD.encode(data)}),
        )
    }
    fn write(&self, args: &Value) -> Result<Value> {
        let overwrite = args["overwrite"] == true;
        let raw = args["content_b64"].as_str().context("缺少文件内容")?;
        ensure!(raw.len() <= MAX.div_ceil(3) * 4, "内容超过 8 MiB 上限");
        let data = STANDARD.decode(raw)?;
        ensure!(data.len() <= MAX, "内容超过 8 MiB 上限");
        if let Some(m) = self.meta()? {
            ensure!(overwrite, "目标已存在，需 overwrite=true 确认覆盖");
            ensure!(kind(&m) == "file", "目标不是普通文件");
        }
        let dir = self.parent()?;
        let name = self.name()?;
        let tmp = PathBuf::from(new_id(".tw-write"));
        let mut f = private_file(&dir, &tmp, true, true)?;
        let result = (|| -> Result<()> {
            f.write_all(&data)?;
            drop(f);
            publish(&dir, &tmp, name, overwrite)
        })();
        if result.is_err() {
            let _ = dir.remove_file(&tmp);
        }
        result?;
        Ok(json!({"path":self.absolute,"size":data.len(),"overwrite":overwrite}))
    }
    pub fn list(&self, args: &Value, scan: bool) -> Result<Value> {
        let Some(meta) = self.meta()? else {
            if scan {
                return Ok(json!({"exists":false,"entries":[]}));
            }
            bail!("不是目录");
        };
        ensure!(meta.is_dir(), "expected a directory");
        let after = if scan {
            args.get("after")
                .map_or(Some(""), Value::as_str)
                .context("invalid cursor")?
        } else {
            ""
        };
        let original = version(&meta);
        ensure!(
            after.is_empty() || args["version"] == original,
            "directory changed during scan"
        );
        let limit = if scan { 128 } else { 1000 };
        let mut names = BinaryHeap::new();
        for entry in self.root.read_dir(&self.rel)? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("unsupported file name"))?;
            if name.as_str() > after {
                names.push(name);
                if names.len() > limit + 1 {
                    names.pop();
                }
            }
        }
        let more = names.len() > limit;
        let mut rows = Vec::new();
        for name in names.into_sorted_vec().into_iter().take(limit) {
            let m = self.root.symlink_metadata(self.rel.join(&name))?;
            let ty = if !scan && m.is_symlink() {
                "link"
            } else {
                kind(&m)
            };
            rows.push(json!({"name":name,"type":ty,"size":if scan||m.is_file(){m.len()}else{0}}));
        }
        if scan {
            ensure!(
                original == version(&self.root.symlink_metadata(&self.rel)?),
                "directory changed during scan"
            );
            Ok(json!({"exists":true,"entries":rows,"version":original,"more":more}))
        } else {
            Ok(json!({"path":self.absolute,"count":rows.len(),"entries":rows}))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_and_relative_paths_share_the_same_root() {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(&[dir.path().to_owned()]).unwrap();
        let named = dir.path().join("project").join("one.txt");
        let relative = files.resolve("project/one.txt").unwrap();
        let absolute = files.resolve(named.to_str().unwrap()).unwrap();
        assert_eq!(absolute.rel, relative.rel);
        assert_eq!(absolute.absolute, relative.absolute);
        assert!(Arc::ptr_eq(&absolute.root, &relative.root));
        assert!(files.resolve("../other").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn drive_and_share_prefixes() {
        for (input, expected) in [
            (r"\\?\C:\Users\data", r"C:\Users\data"),
            (r"\\?\UNC\host\share\dir", r"\\host\share\dir"),
        ] {
            assert_eq!(windows_path(input.into()).unwrap(), Path::new(expected));
        }
        for p in [r"\\.\device", r"C:other", r"\root"] {
            assert!(windows_path(p.into()).is_err());
        }
    }
}
