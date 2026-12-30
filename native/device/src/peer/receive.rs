use super::{
    Job,
    disk::{self, BATCH, BLOCK, Entry, Output, PAGE},
    link::{MAX_PAYLOAD, Network, Pipe},
};
use crate::{
    files::{Files, Target},
    transfer::decompress,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};
use tokio::task::block_in_place;
use tw_protocol::sha256;

#[derive(Default, Serialize)]
struct Stats {
    bytes: u64,
    total: u64,
    files: u64,
    skipped: u64,
    resumed_bytes: u64,
    delta_bytes: u64,
    wire_bytes: u64,
    speed_bps: u64,
    batches: u64,
    window: u64,
    chunk_size: u64,
    route: &'static str,
}
struct Progress {
    stats: Stats,
    last: Instant,
    measured: u64,
}
impl Progress {
    async fn update(&mut self, job: &Job) -> Result<()> {
        let elapsed = self.last.elapsed();
        if elapsed >= Duration::from_millis(500) {
            self.stats.speed_bps = (self.measured as f64 / elapsed.as_secs_f64()) as u64;
            job.report("progress", serde_json::to_value(&self.stats)?)
                .await?;
            self.last = Instant::now();
            self.measured = 0;
        }
        Ok(())
    }
}

fn prepare(
    files: &Files,
    root: &Target,
    args: &super::Args,
    entries: Vec<Entry>,
    index: u64,
    count: u64,
    total: u64,
) -> Result<Vec<Output>> {
    ensure!(
        (1..=128).contains(&entries.len()) && entries.len() as u64 <= count - index,
        "invalid group size"
    );
    let mut names = HashSet::new();
    let mut size = 0u64;
    for (i, e) in entries.iter().enumerate() {
        ensure!(
            e.relative.is_empty() == (i == 0 && index == 0)
                && e.relative.len() <= 16384
                && names.insert(&e.relative),
            "invalid manifest path"
        );
        ensure!(
            !e.relative.is_empty() || e.kind != "file" || count == 1,
            "invalid file manifest"
        );
        size = size.checked_add(e.size).context("invalid entry size")?;
        ensure!(
            size <= total && (entries.len() == 1 || (e.size <= BLOCK && size <= BATCH)),
            "invalid group length"
        );
    }
    entries
        .into_iter()
        .map(|e| Output::begin(files, &args.id, root, e, args.overwrite))
        .collect()
}
fn append(outputs: &mut [Output], mut pos: u64, mut payload: &[u8]) -> Result<()> {
    for out in outputs.iter_mut().filter(|o| !o.state.complete) {
        let len = out.entry.size - out.state.offset;
        if pos >= len {
            pos -= len;
            continue;
        }
        let n = (len - pos).min(payload.len() as u64) as usize;
        out.append(out.state.offset + pos, &payload[..n])?;
        payload = &payload[n..];
        if payload.is_empty() {
            return Ok(());
        }
        pos = 0;
    }
    bail!("unexpected batch offset")
}
fn unpack(meta: &Value, data: &[u8], limit: u64) -> Result<Vec<u8>> {
    let compressed = meta["compressed"]
        .as_bool()
        .context("expected compression flag")?;
    let payload = if compressed {
        decompress(data, MAX_PAYLOAD)?
    } else {
        data.to_vec()
    };
    ensure!(
        !payload.is_empty() && payload.len() as u64 <= limit,
        "invalid data block length"
    );
    if meta["sha"] != sha256(&payload) {
        return Err(Network("block digest mismatch").into());
    }
    Ok(payload)
}

async fn receive_group(
    job: &Job,
    pipe: &mut Pipe<'_>,
    p: &mut Progress,
    group: &mut [Output],
    delta: bool,
) -> Result<()> {
    let batch = job.args.protocol == 2;
    if batch {
        let (mut layout, _) = pipe.recv("layout").await?;
        let resets: Vec<usize> = serde_json::from_value(layout["resets"].take())?;
        ensure!(resets.len() <= group.len(), "invalid resets");
        for index in resets {
            group
                .get_mut(index)
                .context("invalid reset index")?
                .reset()?;
        }
    }
    let mut resumed = 0;
    let mut size = 0;
    for output in group.iter().filter(|o| !o.state.complete) {
        resumed += output.state.offset;
        size += output.entry.size - output.state.offset;
    }
    p.stats.resumed_bytes += resumed;
    p.stats.bytes += resumed;
    let mut base = 0;
    // Legacy peers send an optional reset before the first actual block or commit.
    let mut first = None;
    if !batch {
        let (header, data) = pipe.expect(&["reset", "data", "commit"]).await?;
        if header["op"] == "reset" {
            group[0].reset()?;
            p.stats.bytes -= resumed;
            p.stats.resumed_bytes -= resumed;
            size += resumed;
            resumed = 0;
        } else {
            first = Some((header, data));
        }
    }
    while base < size {
        let (page, spans) = if delta {
            let len = PAGE.min(size - base);
            let (_, sigs) = pipe.recv("signatures").await?;
            let bits = block_in_place(|| group[0].matches(resumed + base, len, &sigs))?;
            pipe.send(json!({"op":"matches"}), &bits).await?;
            (len, disk::spans(&bits, len)?)
        } else {
            (size, vec![(0, size, false)])
        };
        for (from, to, same) in spans {
            let mut pos = base + from;
            if same {
                block_in_place(|| group[0].reuse(resumed + pos, to - from))?;
                p.stats.bytes += to - from;
                p.stats.delta_bytes += to - from;
                p.update(job).await?;
                continue;
            }
            while pos < base + to {
                let (meta, payload) = match first.take() {
                    Some(frame) => frame,
                    None => pipe.recv("data").await?,
                };
                let wire_offset = if batch { pos } else { pos + resumed };
                ensure!(
                    meta["op"] == "data" && meta["offset"] == wire_offset,
                    "unexpected block offset"
                );
                let len = block_in_place(|| -> Result<u64> {
                    let bytes = unpack(&meta, &payload, base + to - pos)?;
                    append(group, pos, &bytes)?;
                    Ok(bytes.len() as u64)
                })?;
                pipe.control(json!({"op":"ack","offset":wire_offset+len}))
                    .await?;
                pos += len;
                p.stats.bytes += len;
                p.stats.wire_bytes += payload.len() as u64;
                p.stats.chunk_size = meta["chunk_size"].as_u64().unwrap_or(0);
                p.stats.window = meta["window"].as_u64().unwrap_or(0);
                p.measured += len;
                p.update(job).await?;
            }
        }
        base += page;
    }
    if let Some((meta, _)) = first {
        ensure!(meta["op"] == "commit", "expected commit");
    } else {
        pipe.recv("commit").await?;
    }
    Ok(())
}

pub async fn target(job: &Job, pipe: &mut Pipe<'_>) -> Result<()> {
    let root = disk::root(&job.files, &job.args.target)?;
    let batch = job.args.protocol == 2;
    let (meta, _) = pipe.recv("manifest").await?;
    let count = meta["entries"].as_u64().context("invalid entry count")?;
    let total = meta["total"].as_u64().context("invalid manifest size")?;
    ensure!(count > 0 && total <= i64::MAX as u64, "invalid manifest");
    let mut p = Progress {
        stats: Stats {
            total,
            route: pipe.link.route(),
            ..Default::default()
        },
        last: Instant::now(),
        measured: 0,
    };
    job.report("progress", serde_json::to_value(&p.stats)?)
        .await?;
    let mut index = 0;
    while index < count {
        let entries = if batch {
            let (mut header, _) = pipe.recv("group").await?;
            serde_json::from_value(header["entries"].take())?
        } else {
            let (mut header, _) = pipe.recv("begin").await?;
            vec![serde_json::from_value(header["entry"].take())?]
        };
        let files = job.files.clone();
        let dest = root.clone();
        let args = job.args.clone();
        let remaining = total - p.stats.bytes;
        let mut group = pipe
            .slow(move || prepare(&files, &dest, &args, entries, index, count, remaining))
            .await?;
        index += group.len() as u64;
        let delta = batch && group[0].delta();
        if batch {
            let states = group.iter().map(|o| &o.state).collect::<Vec<_>>();
            pipe.control(json!({"op":"states","states":states,"delta":delta}))
                .await?;
            if group[0].entry.size <= BLOCK {
                p.stats.batches += 1;
            }
        } else {
            let mut state = serde_json::to_value(&group[0].state)?;
            state["op"] = json!("state");
            pipe.control(state).await?;
        }
        let mut files = 0;
        for out in &group {
            if out.entry.kind == "file" {
                files += 1;
                if out.state.complete {
                    p.stats.skipped += 1;
                    p.stats.bytes += out.entry.size;
                }
            }
        }
        if group.iter().any(|o| !o.state.complete) {
            receive_group(job, pipe, &mut p, &mut group, delta).await?;
            let files = job.files.clone();
            let cancelled = job.cancelled.clone();
            pipe.slow(move || {
                group
                    .into_iter()
                    .try_for_each(|out| out.commit(&files, &cancelled))
            })
            .await?;
            pipe.control(json!({"op":"committed"})).await?;
        }
        p.stats.files += files;
        p.update(job).await?;
    }
    let (mut end, _) = pipe.recv("finish").await?;
    ensure!(p.stats.bytes == total, "invalid final size");
    block_in_place(|| disk::clean(&job.args.id, &root))?;
    let mut report = serde_json::to_value(p.stats)?;
    report["sample"] = end["sample"].take();
    job.report("done", report).await
}
