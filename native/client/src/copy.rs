//! Both ends use the v0.9 resumable protocol. A dropped connection leaves a
//! private partial on the receiving end. Commit only after verifying the digest.
use super::Hub;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{io::Read, path::PathBuf, time::Instant};
use tw_files::{
    files::{Files, Target, expand, version},
    transfer::{self, CHUNK, MAX_SIZE, digest},
};
use tw_protocol::valid_digest;

#[derive(clap::Args)]
pub struct Options {
    #[arg(long)]
    overwrite: bool,
    #[arg(long)]
    restart: bool,
    #[arg(long)]
    ack_risk: bool,
    /// Compress chunks when this reduces the transmitted size.
    #[arg(long)]
    compress: bool,
}
enum End<'a> {
    Local(&'a Target),
    Device {
        hub: &'a Hub,
        did: &'a str,
        path: &'a str,
        ack: bool,
    },
}
impl End<'_> {
    async fn step(&self, op: &str, mut args: Value) -> Result<Value> {
        args["op"] = json!(op);
        match self {
            End::Local(file) => transfer::step(file, &args),
            End::Device {
                hub,
                did,
                path,
                ack,
            } => {
                args["path"] = json!(path);
                args["ack_risk"] = json!(ack);
                let value = if matches!(hub.route, super::Route::Direct(_)) {
                    hub.task(did, "transfer", args).await?["result"].take()
                } else {
                    let body = json!({"device_id":did,"arguments":args});
                    hub.api("api/transfer", Some(&body)).await?
                };
                ensure!(
                    value["ok"] == true,
                    "{}",
                    value["error"].as_str().unwrap_or("传输失败")
                );
                Ok(value)
            }
        }
    }
}
pub async fn run(
    hub: &Hub,
    did: &str,
    path: &str,
    local: PathBuf,
    options: Options,
    upload: bool,
) -> Result<Value> {
    let start = Instant::now();
    let absolute = std::path::absolute(expand(&local)?)?;
    let parent = absolute
        .parent()
        .context("无效的文件路径")?
        .canonicalize()?;
    let name = absolute
        .file_name()
        .and_then(|s| s.to_str())
        .context("无效的文件名")?;
    tw_files::files::check_name(name)?;
    let target = Files::new(&[parent])?.resolve(name)?;
    let original = target.meta()?.as_ref().map(version);
    ensure!(
        upload || original.is_none() || options.overwrite,
        "本地目标已存在，覆盖请指定 --overwrite"
    );
    let remote = End::Device {
        hub,
        did,
        path,
        ack: options.ack_risk,
    };
    let (source, dest) = if upload {
        (End::Local(&target), remote)
    } else {
        (remote, End::Local(&target))
    };
    let stat = source.step("stat", json!({})).await?;
    let size = stat["size"]
        .as_u64()
        .filter(|n| *n <= MAX_SIZE)
        .context("无效的文件大小")?;
    let sha = stat["sha256"]
        .as_str()
        .filter(|s| valid_digest(s))
        .context("无效的文件摘要")?;
    let mut meta = json!({"size":size,"sha256":sha,"overwrite":options.overwrite});
    if !upload {
        // Ask the shared writer to guard the identity of this local destination.
        meta["relative"] = json!(name);
        meta["expected_version"] = json!(original);
    }
    let mut begin = meta.clone();
    begin["restart"] = json!(options.restart);
    let mut state = dest.step("begin", begin).await?;
    let resumed = state["offset"]
        .as_u64()
        .filter(|n| *n <= size)
        .context("无效的断点")?;
    if state["complete"] != true {
        if upload && resumed > 0 {
            ensure!(
                digest(target.open()?.take(resumed))? == state["prefix"],
                "断点前缀不一致，请使用 --restart"
            );
        }
        let mut offset = resumed;
        while offset < size {
            let mut data = source
                .step(
                    "read",
                    json!({"offset":offset,"version":stat["version"],"compress":options.compress}),
                )
                .await?;
            ensure!(data["offset"] == offset, "源端偏移不匹配");
            let mut chunk = meta.clone();
            chunk["offset"] = json!(offset);
            chunk["content_b64"] = data["content_b64"].take();
            chunk["chunk_sha256"] = data["sha256"].take();
            chunk["encoding"] = data.get("encoding").cloned().unwrap_or(json!("raw"));
            let reply = dest.step("append", chunk).await?;
            offset = (offset + CHUNK as u64).min(size);
            ensure!(reply["offset"] == offset, "接收端偏移不匹配");
        }
        state = dest.step("commit", meta).await?;
    }
    ensure!(
        state["complete"] == true && state["sha256"] == sha,
        "文件校验失败，请使用 --restart"
    );
    let route = if matches!(hub.route, super::Route::Direct(_)) {
        "lan"
    } else {
        "hub"
    };
    Ok(
        json!({"ok":true,"route":route,"device_id":did,"path":path,"size":size,"sha256":sha,"resumed_bytes":resumed,
        "elapsed_ms":start.elapsed().as_millis()}),
    )
}
