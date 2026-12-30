//! Source snapshots and per-file staging shared by local, direct and relay jobs.
use crate::{
    files::{Files, Target, check_name, kind, metadata, private_file, staging, version},
    transfer::digest,
};
use anyhow::{Context, Result, bail, ensure};
use cap_std::fs::{Dir, File, Metadata};
use ring::digest::{SHA256, digest as checksum};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};
use tw_protocol::{sha256, valid_digest};

pub const BLOCK: u64 = 64 * 1024;
pub const PAGE: u64 = 1024 * BLOCK;
pub const BATCH: u64 = 512 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub relative: String,
    pub kind: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip)]
    tag: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct State {
    pub offset: u64,
    pub complete: bool,
    pub prefix: String,
}

fn tag(m: &Metadata) -> String {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        format!("{}:{}:{}", version(m), m.ctime(), m.ctime_nsec())
    }
    #[cfg(not(unix))]
    version(m)
}

pub fn root(files: &Files, path: &str) -> Result<Target> {
    let t = files.resolve(path)?;
    check_name(
        t.absolute
            .file_name()
            .and_then(|n| n.to_str())
            .context("select a project folder")?,
    )?;
    Ok(t)
}

pub fn manifest(root: &Target) -> Result<Vec<Entry>> {
    let mut stack = vec![String::new()];
    let mut entries = Vec::new();
    while let Some(relative) = stack.pop() {
        let t = root.child(&relative)?;
        let meta = t.meta()?.context("source does not exist")?;
        let kind = kind(&meta);
        let mut entry = Entry {
            relative,
            kind: kind.into(),
            size: 0,
            sha256: None,
            tag: tag(&meta),
        };
        match kind {
            "dir" => {
                let mut names = Vec::new();
                for row in t.root.read_dir(&t.rel)? {
                    let name = row?
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("invalid file name"))?;
                    if staging(&name) {
                        continue;
                    }
                    check_name(&name)?;
                    names.push(name);
                }
                names.sort();
                for name in names.into_iter().rev() {
                    let path = if entry.relative.is_empty() {
                        name
                    } else {
                        format!("{}/{name}", entry.relative)
                    };
                    ensure!(path.len() <= 16384, "file metadata too large");
                    stack.push(path);
                }
            }
            "file" => {
                entry.size = meta.len();
                entry.sha256 = Some(digest(t.open()?)?);
            }
            _ => bail!("unsupported link or special file"),
        }
        entry.verify(root)?;
        entries.push(entry);
    }
    Ok(entries)
}

impl Entry {
    pub fn verify(&self, root: &Target) -> Result<()> {
        let m = root
            .child(&self.relative)?
            .meta()?
            .context("source disappeared")?;
        ensure!(
            tag(&m) == self.tag && kind(&m) == self.kind,
            "source changed during transfer"
        );
        Ok(())
    }
    pub fn open(&self, root: &Target) -> Result<File> {
        let file = root.child(&self.relative)?.open()?;
        ensure!(
            self.kind == "file" && tag(&file.metadata()?) == self.tag,
            "source changed during transfer"
        );
        Ok(file)
    }
}

pub fn read(file: &mut File, offset: u64, length: u64) -> Result<Vec<u8>> {
    ensure!(length <= 1024 * 1024, "invalid read range");
    let mut data = vec![0; length as usize];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut data)?;
    Ok(data)
}

fn prefix(id: &str, root: &Target) -> String {
    let digest = sha256(format!("{id}\0{}", root.absolute.display()));
    format!(".tw-{}", &digest[..32])
}

fn part_name(id: &str, root: &Target, relative: &str) -> PathBuf {
    PathBuf::from(format!(
        "{}{}.part",
        prefix(id, root),
        &sha256(relative)[..32]
    ))
}

pub fn clean(id: &str, root: &Target) -> Result<()> {
    if root.meta()?.is_some_and(|m| m.is_dir()) {
        let prefix = prefix(id, root);
        let dir = root.root.open_dir(&root.rel)?;
        for entry in dir.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|s| s.starts_with(&prefix) && staging(s))
                && kind(&dir.symlink_metadata(&name)?) == "file"
            {
                dir.remove_file(name)?;
            }
        }
    } else if let Some(parent) = root.rel.parent() {
        let part = parent.join(part_name(id, root, ""));
        if metadata(&root.root, &part)?.is_some_and(|m| kind(&m) == "file") {
            root.root.remove_file(part)?;
        }
    }
    Ok(())
}

struct Stage {
    dir: Dir,
    name: PathBuf,
    file: File,
    basis: Option<File>,
    original: Option<String>,
    pos: u64,
}

pub struct Output {
    pub entry: Entry,
    pub state: State,
    dest: Target,
    stage: Option<Stage>,
}

impl Output {
    pub fn begin(
        files: &Files,
        id: &str,
        root: &Target,
        entry: Entry,
        overwrite: bool,
    ) -> Result<Self> {
        let dest = root.child(&entry.relative)?;
        let _lock = files.lock(&dest.absolute);
        if entry.kind == "dir" && entry.size == 0 {
            dest.root.create_dir_all(&dest.rel)?;
            return Ok(Self {
                dest,
                entry,
                state: State {
                    offset: 0,
                    complete: true,
                    prefix: sha256([]),
                },
                stage: None,
            });
        }
        ensure!(
            entry.kind == "file" && entry.size <= i64::MAX as u64,
            "invalid file manifest"
        );
        let expected = entry
            .sha256
            .as_deref()
            .filter(|s| valid_digest(s))
            .context("invalid file digest")?;
        let parent = dest.parent()?;
        let existing = metadata(&parent, dest.name()?)?;
        let original = existing.as_ref().map(tag);
        let mut basis = None;
        if let Some(m) = existing {
            ensure!(kind(&m) == "file", "destination is not a regular file");
            let mut file = dest.open()?;
            if m.len() == entry.size
                && digest(&mut file)? == expected
                && Some(tag(&file.metadata()?)) == original
            {
                let state = State {
                    offset: entry.size,
                    complete: true,
                    prefix: expected.into(),
                };
                return Ok(Self {
                    dest,
                    entry,
                    state,
                    stage: None,
                });
            }
            ensure!(overwrite, "destination exists, use --overwrite");
            if entry.size > BLOCK {
                basis = Some(file);
            }
        }
        let dir = if entry.relative.is_empty() {
            parent
        } else {
            root.root.open_dir(&root.rel)?
        };
        let name = part_name(id, root, &entry.relative);
        let create = metadata(&dir, &name)?.is_none();
        let mut file = private_file(&dir, &name, create, true)?;
        let mut pos = file.metadata()?.len();
        if pos > entry.size {
            file.set_len(0)?;
            pos = 0;
        }
        let state = State {
            offset: pos,
            complete: false,
            prefix: digest(&mut file)?,
        };
        Ok(Self {
            dest,
            entry,
            state,
            stage: Some(Stage {
                dir,
                name,
                file,
                basis,
                original,
                pos,
            }),
        })
    }
    pub fn delta(&self) -> bool {
        self.stage.as_ref().is_some_and(|s| s.basis.is_some())
    }
    pub fn reset(&mut self) -> Result<()> {
        let stage = self.stage.as_mut().context("invalid reset state")?;
        ensure!(stage.pos > 0, "invalid reset");
        stage.file.set_len(0)?;
        stage.file.rewind()?;
        stage.pos = 0;
        self.state.offset = 0;
        Ok(())
    }
    pub fn append(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let stage = self.stage.as_mut().context("file not started")?;
        ensure!(
            offset == stage.pos && offset + data.len() as u64 <= self.entry.size,
            "unexpected block offset"
        );
        stage.file.write_all(data)?;
        stage.pos += data.len() as u64;
        Ok(())
    }
    pub fn matches(&mut self, pos: u64, len: u64, signatures: &[u8]) -> Result<Vec<u8>> {
        let stage = self.stage.as_mut().context("file not started")?;
        let basis = stage.basis.as_mut().context("no original file")?;
        ensure!(
            len <= PAGE && signatures.len() == len.div_ceil(BLOCK) as usize * 32,
            "invalid signatures"
        );
        ensure!(
            Some(tag(&basis.metadata()?)) == stage.original,
            "destination changed"
        );
        let mut matched = Vec::with_capacity(signatures.len() / 32);
        let original_size = basis.metadata()?.len();
        let mut offset = pos;
        let mut buffer = vec![0; BLOCK as usize];
        basis.seek(SeekFrom::Start(pos))?;
        for sig in signatures.chunks_exact(32) {
            let n = BLOCK.min(pos + len - offset);
            let same = if offset + n <= original_size {
                let data = &mut buffer[..n as usize];
                basis.read_exact(data)?;
                checksum(&SHA256, data).as_ref() == sig
            } else {
                false
            };
            matched.push(u8::from(same));
            offset += n;
        }
        Ok(matched)
    }
    pub fn reuse(&mut self, offset: u64, len: u64) -> Result<()> {
        let stage = self.stage.as_mut().context("file not started")?;
        let basis = stage.basis.as_mut().context("no original file")?;
        ensure!(
            offset == stage.pos && len <= PAGE && offset + len <= self.entry.size,
            "unexpected reuse range"
        );
        ensure!(
            Some(tag(&basis.metadata()?)) == stage.original,
            "destination changed"
        );
        basis.seek(SeekFrom::Start(offset))?;
        let mut reader =
            std::io::BufReader::with_capacity((256 * 1024).min(len as usize), basis.take(len));
        let copied = std::io::copy(&mut reader, &mut stage.file)?;
        ensure!(copied == len, "original truncated");
        stage.pos += copied;
        Ok(())
    }
    pub fn commit(
        self,
        files: &Files,
        cancelled: &tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        let Some(mut stage) = self.stage else {
            return Ok(());
        };
        let _lock = files.lock(&self.dest.absolute);
        let m = stage.file.metadata()?;
        ensure!(
            stage.pos == self.entry.size && m.len() == stage.pos,
            "incomplete file"
        );
        stage.file.rewind()?;
        ensure!(
            Some(digest(&mut stage.file)?) == self.entry.sha256,
            "size or SHA-256 mismatch"
        );
        stage.file.sync_all()?;
        drop(stage.file);
        drop(stage.basis);
        ensure!(
            metadata(&stage.dir, &stage.name)?
                .is_some_and(|p| kind(&p) == "file" && tag(&p) == tag(&m)),
            "staging file changed"
        );
        let parent = self.dest.parent()?;
        let name = self.dest.name()?;
        ensure!(
            metadata(&parent, name)?.as_ref().map(tag) == stage.original,
            "destination changed during transfer"
        );
        ensure!(!cancelled.is_cancelled(), "transfer cancelled");
        if stage.original.is_some() {
            stage.dir.rename(&stage.name, &parent, name)?;
        } else {
            stage.dir.hard_link(&stage.name, &parent, name)?;
            stage.dir.remove_file(&stage.name)?;
        }
        Ok(())
    }
}

pub fn signatures(
    file: &mut File,
    offset: u64,
    len: u64,
    cancelled: &tokio_util::sync::CancellationToken,
) -> Result<Vec<u8>> {
    ensure!(len <= PAGE, "invalid page");
    let mut sigs = Vec::with_capacity(len.div_ceil(BLOCK) as usize * 32);
    let mut pos = 0;
    let mut buffer = vec![0; BLOCK as usize];
    file.seek(SeekFrom::Start(offset))?;
    while pos < len {
        ensure!(!cancelled.is_cancelled(), "transfer cancelled");
        let size = BLOCK.min(len - pos);
        let data = &mut buffer[..size as usize];
        file.read_exact(data)?;
        sigs.extend_from_slice(checksum(&SHA256, data).as_ref());
        pos += size;
    }
    Ok(sigs)
}

pub fn spans(bits: &[u8], len: u64) -> Result<Vec<(u64, u64, bool)>> {
    ensure!(
        bits.len() == len.div_ceil(BLOCK) as usize,
        "invalid match count"
    );
    let mut start = 0;
    let mut spans = Vec::new();
    for (i, &bit) in bits.iter().enumerate() {
        ensure!(bit <= 1, "invalid match");
        if bits.get(i + 1) != Some(&bit) {
            let end = ((i + 1) as u64 * BLOCK).min(len);
            spans.push((start, end, bit == 1));
            start = end;
        }
    }
    Ok(spans)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pages_coalesce_and_handle_short_tail() {
        assert_eq!(
            spans(&[1, 1, 0], 2 * BLOCK + 7).unwrap(),
            [(0, 2 * BLOCK, true), (2 * BLOCK, 2 * BLOCK + 7, false)]
        );
        assert!(spans(&[1, 2], BLOCK + 1).is_err());
        assert!(spans(&[], BLOCK + 1).is_err());
    }
}
