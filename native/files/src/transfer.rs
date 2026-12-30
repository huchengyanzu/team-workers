//! The controller's 0.9 upload/download and directory sync protocol.
use crate::files::{Target, kind, metadata, private_file, publish, version};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use ring::digest::{Context as Hasher, SHA256};
use serde_json::{Value, json};
use std::{
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};
use tw_protocol::{sha256, valid_digest};

pub const CHUNK: usize = 512 * 1024;
pub const MAX_SIZE: u64 = 128 * 1024 * 1024 * 1024;

fn number(args: &Value, name: &str) -> Result<u64> {
    args[name]
        .as_u64()
        .filter(|n| *n <= MAX_SIZE)
        .with_context(|| format!("invalid {name}"))
}

pub fn digest(mut input: impl Read) -> Result<String> {
    let mut hash = Hasher::new(&SHA256);
    let mut buffer = vec![0; 256 * 1024];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hex::encode(hash.finish().as_ref()))
}

pub fn decompress(bytes: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut d = Decompress::new(true);
    let mut dest = vec![0; limit + 1];
    let state = d.decompress(bytes, &mut dest, FlushDecompress::Finish)?;
    ensure!(
        state == Status::StreamEnd
            && d.total_in() == bytes.len() as u64
            && d.total_out() <= limit as u64,
        "invalid compressed chunk"
    );
    dest.truncate(d.total_out() as usize);
    Ok(dest)
}

pub fn compress(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

fn unpack(args: &Value) -> Result<Vec<u8>> {
    let raw = args["content_b64"]
        .as_str()
        .filter(|s| s.len() <= CHUNK.div_ceil(3) * 4)
        .context("invalid chunk")?;
    let data = STANDARD.decode(raw)?;
    let data = match args.get("encoding").map_or(Some("raw"), Value::as_str) {
        Some("raw") => data,
        Some("zlib") => decompress(&data, CHUNK)?,
        _ => bail!("unsupported chunk encoding"),
    };
    ensure!(
        !data.is_empty() && data.len() <= CHUNK,
        "invalid chunk size"
    );
    ensure!(args["chunk_sha256"] == sha256(&data), "bad chunk sha256");
    Ok(data)
}

pub fn step(t: &Target, args: &Value) -> Result<Value> {
    let op = args["op"].as_str().context("invalid transfer operation")?;
    match op {
        "scan" => t.list(args, true),
        "mkdir" => {
            t.root.create_dir_all(&t.rel)?;
            Ok(json!({}))
        }
        "stat" | "read" => {
            let mut f = t.open()?;
            let meta = f.metadata()?;
            let size = meta.len();
            ensure!(size <= MAX_SIZE, "invalid size");
            let tag = version(&meta);
            let result = if op == "stat" {
                json!({"size":size,"version":tag,"sha256":digest(&mut f)?})
            } else {
                let offset = number(args, "offset")?;
                ensure!(
                    offset < size && args["version"] == tag,
                    "source changed or offset out of range"
                );
                f.seek(SeekFrom::Start(offset))?;
                let mut data = vec![0; (size - offset).min(CHUNK as u64) as usize];
                f.read_exact(&mut data)?;
                let hash = sha256(&data);
                let mut encoding = "raw";
                if args["compress"] == true {
                    let encoded = compress(&data)?;
                    if encoded.len() < data.len() {
                        data = encoded;
                        encoding = "zlib";
                    }
                }
                json!({"offset":offset,"sha256":hash,"encoding":encoding,"content_b64":STANDARD.encode(data)})
            };
            ensure!(version(&f.metadata()?) == tag, "source changed during read");
            Ok(result)
        }
        "begin" | "append" | "commit" => receive(t, op, args),
        _ => bail!("invalid transfer operation"),
    }
}

fn receive(t: &Target, op: &str, args: &Value) -> Result<Value> {
    let size = number(args, "size")?;
    let hash = args["sha256"]
        .as_str()
        .filter(|s| valid_digest(s))
        .context("invalid sha256")?;
    let overwrite = args["overwrite"] == true;
    let complete = || json!({"offset":size,"sha256":hash,"complete":true});
    let existing = t.meta()?;
    if let Some(m) = &existing {
        ensure!(kind(m) == "file", "destination is not a file");
        if op != "append" && m.len() == size && digest(t.open()?)? == hash {
            return Ok(complete());
        }
        ensure!(overwrite, "destination exists, use --overwrite");
        ensure!(
            args.get("relative").is_none() || args["expected_version"] == version(m),
            "destination changed during sync"
        );
    } else {
        ensure!(
            args["expected_version"].is_null(),
            "destination removed during sync"
        );
    }
    let dir = t.parent()?;
    let name = t.name()?;
    let key = sha256(format!(
        "{}{hash}",
        name.to_str().context("invalid file name")?
    ));
    let part = PathBuf::from(format!(".tw-{key}.part"));
    let create = op == "begin" && metadata(&dir, &part)?.is_none();
    let mut file = private_file(&dir, &part, create, true)?;
    if op == "begin" {
        if args["restart"] == true {
            file.set_len(0)?;
        }
        let offset = file.metadata()?.len();
        ensure!(offset <= size, "invalid partial length, use --restart");
        return Ok(json!({"offset":offset,"prefix":digest(&mut file)?}));
    }
    let received = file.metadata()?.len();
    if op == "append" {
        let offset = number(args, "offset")?;
        let data = unpack(args)?;
        let end = offset + data.len() as u64;
        ensure!(end <= size, "invalid chunk length");
        file.seek(SeekFrom::Start(offset))?;
        if received == offset {
            file.write_all(&data)?;
        } else if received == end {
            let mut old = vec![0; data.len()];
            file.read_exact(&mut old)?;
            ensure!(old == data, "conflicting retry");
        } else {
            bail!("unexpected offset");
        }
        return Ok(json!({"offset":end}));
    }
    let verified = version(&file.metadata()?);
    ensure!(
        received == size && digest(&mut file)? == hash,
        "size or SHA-256 mismatch"
    );
    file.sync_all()?;
    drop(file);
    ensure!(
        metadata(&dir, &part)?.is_some_and(|m| kind(&m) == "file" && version(&m) == verified),
        "staging file changed"
    );
    ensure!(
        metadata(&dir, name)?.as_ref().map(version) == existing.as_ref().map(version),
        "destination changed before commit"
    );
    publish(&dir, &part, name, overwrite)?;
    Ok(complete())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::Files;
    #[test]
    fn retries_and_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let files = Files::new(&[tmp.path().to_path_buf()]).unwrap();
        let send = |args: &Value| files.dispatch("transfer", args);
        let mut meta = json!({"op":"begin","path":"dir/file","size":3,"sha256":sha256(b"abc")});
        assert_eq!(send(&meta).unwrap()["offset"], 0);
        meta["op"] = json!("append");
        meta["offset"] = json!(0);
        meta["content_b64"] = json!("YWJj");
        assert!(send(&meta).is_err());
        meta["chunk_sha256"] = meta["sha256"].clone();
        assert_eq!(send(&meta).unwrap()["offset"], 3);
        assert_eq!(send(&meta).unwrap()["offset"], 3);
        meta["op"] = json!("begin");
        assert_eq!(send(&meta).unwrap()["prefix"], meta["sha256"]);
        meta["op"] = json!("commit");
        assert_eq!(send(&meta).unwrap()["complete"], true);
        assert_eq!(send(&meta).unwrap()["complete"], true);
        assert_eq!(std::fs::read(tmp.path().join("dir/file")).unwrap(), b"abc");
    }
    #[test]
    fn compressed_limits() {
        let mut payload = compress(&[0; 4096]).unwrap();
        assert_eq!(decompress(&payload, 4096).unwrap().len(), 4096);
        assert!(decompress(&payload, 4095).is_err());
        payload.push(1);
        assert!(decompress(&payload, 8192).is_err());
    }
    #[test]
    #[cfg(unix)]
    fn denies_escapes() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        let files = Files::new(&[tmp.path().to_path_buf()]).unwrap();
        std::os::unix::fs::symlink(out.path(), tmp.path().join("link")).unwrap();
        let p = out.path().join("file");
        std::fs::write(&p, "unchanged").unwrap();
        std::fs::hard_link(&p, tmp.path().join("hard")).unwrap();
        for path in ["../test", "link/file", "hard", p.to_str().unwrap()] {
            assert!(
                files
                    .dispatch(
                        "file_write",
                        &json!({"path":path,"overwrite":true,"content_b64":"eA=="})
                    )
                    .is_err()
            );
        }
        assert_eq!(std::fs::read(p).unwrap(), b"unchanged");
    }
}
