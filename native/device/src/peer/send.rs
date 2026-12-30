use super::{
    Job,
    disk::{self, BATCH, BLOCK, Entry, PAGE, State},
    link::{MAX_PAYLOAD, Network, Pipe},
};
use crate::{
    files::Target,
    transfer::{compress, digest},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::Read,
    time::{Duration, Instant},
};
use tokio::task::block_in_place;
use tw_protocol::sha256;

struct Flow {
    chunk: u64,
    max: u64,
    window: usize,
    pending: VecDeque<(u64, Instant)>,
    limit: u64,
    next: Instant,
    adjust_after: usize,
}

impl Flow {
    fn new(pipe: &Pipe<'_>, limit: u64) -> Self {
        let max = if pipe.link.route() == "relay" {
            BATCH
        } else {
            MAX_PAYLOAD as u64
        };
        let max = if limit == 0 {
            max
        } else {
            max.min((limit / 4).max(1))
        };
        Self {
            chunk: BLOCK.min(max),
            max,
            window: 3,
            pending: VecDeque::new(),
            limit,
            next: Instant::now(),
            adjust_after: 0,
        }
    }
    async fn push(&mut self, pipe: &mut Pipe<'_>, pos: u64, data: Vec<u8>) -> Result<()> {
        if self.limit > 0 {
            tokio::time::sleep_until(self.next.into()).await;
            self.next = self.next.max(Instant::now())
                + Duration::from_secs_f64(data.len() as f64 / self.limit as f64);
        }
        let end = pos + data.len() as u64;
        let (payload, sha, compressed) = block_in_place(|| pack(data))?;
        self.pending.push_back((end, Instant::now()));
        pipe.send(json!({"op":"data","offset":pos,"sha":sha,"compressed":compressed,"chunk_size":self.chunk,"window":self.window}),&payload).await
    }
    async fn ack(&mut self, pipe: &mut Pipe<'_>) -> Result<()> {
        let (msg, _) = pipe.recv("ack").await?;
        let (end, start) = self
            .pending
            .pop_front()
            .context("unexpected acknowledgement")?;
        if msg["offset"] != end {
            return Err(Network("invalid acknowledgement").into());
        }
        if self.adjust_after > 0 {
            self.adjust_after -= 1;
            return Ok(());
        }
        let delay = start.elapsed();
        if delay > Duration::from_millis(750) {
            self.window = (self.window / 2).max(2);
            self.chunk = (self.chunk / 2).max(32768).min(self.max);
        } else if delay < Duration::from_millis(150) {
            self.chunk = (self.chunk * 2).min(self.max);
            self.window = (self.window + 1).min(8);
        }
        self.adjust_after = self.pending.len();
        Ok(())
    }
}

fn pack(data: Vec<u8>) -> Result<(Vec<u8>, String, bool)> {
    let hash = sha256(&data);
    if data.len() > 4096 && compress(&data[..4096])?.len() < 3600 {
        let payload = compress(&data)?;
        if payload.len() * 100 < data.len() * 95 {
            return Ok((payload, hash, true));
        }
    }
    Ok((data, hash, false))
}

fn group_size(entries: &[Entry]) -> Result<usize> {
    let mut bytes = 0;
    let mut metadata = 0;
    for (i, e) in entries.iter().take(128).enumerate() {
        bytes += e.size;
        metadata += serde_json::to_vec(e)?.len() + 1;
        if e.size > BLOCK || metadata > 48 * 1024 || bytes > BATCH {
            return Ok(i.max(1));
        }
    }
    Ok(entries.len().min(128))
}

struct Layout {
    states: Vec<State>,
    resets: Vec<usize>,
    payload: Option<Vec<u8>>,
}
fn prepare(
    root: &Target,
    entries: &[Entry],
    mut states: Vec<State>,
    small: bool,
) -> Result<Layout> {
    ensure!(states.len() == entries.len(), "invalid state count");
    let mut payload = small.then(Vec::new);
    let mut resets = Vec::new();
    for (i, (entry, state)) in entries.iter().zip(&mut states).enumerate() {
        if state.complete {
            entry.verify(root)?;
            continue;
        }
        ensure!(
            entry.kind == "file" && state.offset <= entry.size,
            "invalid resume offset"
        );
        if state.offset != 0 && digest(entry.open(root)?.take(state.offset))? != state.prefix {
            state.offset = 0;
            resets.push(i);
        }
        if let Some(data) = payload.as_mut() {
            data.extend(disk::read(
                &mut entry.open(root)?,
                state.offset,
                entry.size - state.offset,
            )?);
        }
    }
    Ok(Layout {
        states,
        resets,
        payload,
    })
}

pub async fn source(job: &Job, pipe: &mut Pipe<'_>) -> Result<()> {
    let root = disk::root(&job.files, &job.args.source)?;
    let snapshot = root.clone();
    let manifest = pipe.slow(move || disk::manifest(&snapshot)).await?;
    let total = manifest
        .iter()
        .try_fold(0u64, |n, e| n.checked_add(e.size))
        .context("manifest size overflow")?;
    pipe.control(json!({"op":"manifest","total":total,"entries":manifest.len()}))
        .await?;
    let mut flow = Flow::new(pipe, job.args.limit_bps);
    let mut index = 0;
    let batch = job.args.protocol == 2;
    while index < manifest.len() {
        let count = if batch {
            group_size(&manifest[index..])?
        } else {
            1
        };
        let group = &manifest[index..index + count];
        let first = &group[0];
        index += count;
        // While the receiver checks its existing file, prepare the first page of
        // block hashes. No new wire messages, no cache across jobs. A resume or
        // a new destination cancels the speculative read at the next block.
        let mut preview = None;
        let (states, delta) = if batch {
            pipe.control(json!({"op":"group","entries":group})).await?;
            if job.args.overwrite && first.size > BLOCK {
                let entry = first.clone();
                let dir = root.clone();
                let stop = job.cancelled.child_token();
                let guard = stop.clone().drop_guard();
                let handle = tokio::task::spawn_blocking(move || {
                    disk::signatures(&mut entry.open(&dir)?, 0, entry.size.min(PAGE), &stop)
                });
                preview = Some((guard, handle));
            }
            let (mut reply, _) = pipe.recv("states").await?;
            if reply["delta"] != true || reply["states"][0]["offset"] != 0 {
                preview = None;
            }
            (
                serde_json::from_value(reply["states"].take())?,
                reply["delta"] == true,
            )
        } else {
            pipe.control(json!({"op":"begin","entry":first})).await?;
            let (reply, _) = pipe.recv("state").await?;
            (vec![serde_json::from_value(reply)?], false)
        };
        let small = batch && first.size <= BLOCK;
        let copied = group.to_vec();
        let path = root.clone();
        let layout = pipe
            .slow(move || prepare(&path, &copied, states, small))
            .await?;
        if layout.states.iter().all(|s| s.complete) {
            continue;
        }
        if batch {
            pipe.control(json!({"op":"layout","resets":layout.resets}))
                .await?;
        } else if !layout.resets.is_empty() {
            pipe.control(json!({"op":"reset"})).await?;
        }
        let offset = if small { 0 } else { layout.states[0].offset };
        let size = layout
            .payload
            .as_ref()
            .map_or(first.size - offset, |bytes| bytes.len() as u64);
        let mut file = if small {
            None
        } else {
            Some(first.open(&root)?)
        };
        let mut base = 0;
        while base < size {
            let (page, spans) = if delta && !small {
                let len = (size - base).min(PAGE);
                let f = file.as_mut().context("missing source")?;
                let sigs = if let Some((_guard, handle)) = preview.take() {
                    handle.await??
                } else {
                    block_in_place(|| disk::signatures(f, offset + base, len, &job.cancelled))?
                };
                pipe.send(json!({"op":"signatures"}), &sigs).await?;
                let (_, matches) = pipe.recv("matches").await?;
                (len, disk::spans(&matches, len)?)
            } else {
                (size, vec![(0, size, false)])
            };
            for (from, to, same) in spans {
                if same {
                    continue;
                }
                let mut pos = base + from;
                while pos < base + to {
                    while flow.pending.len() >= flow.window {
                        flow.ack(pipe).await?;
                    }
                    let len = flow.chunk.min(base + to - pos);
                    let data = if let Some(data) = layout.payload.as_ref() {
                        data[pos as usize..(pos + len) as usize].to_vec()
                    } else {
                        let file = file.as_mut().context("missing source")?;
                        block_in_place(|| disk::read(file, offset + pos, len))?
                    };
                    flow.push(pipe, if batch { pos } else { offset + pos }, data)
                        .await?;
                    pos += len;
                }
            }
            while !flow.pending.is_empty() {
                flow.ack(pipe).await?;
            }
            base += page;
        }
        block_in_place(|| group.iter().try_for_each(|e| e.verify(&root)))?;
        pipe.control(json!({"op":"commit"})).await?;
        pipe.recv("committed").await?;
    }
    pipe.slow(move || {
        manifest
            .iter()
            .filter(|e| e.kind == "dir")
            .try_for_each(|e| e.verify(&root))
    })
    .await?;
    let mut sample: Value = pipe.link.sample();
    if let Some(start) = pipe.first_payload {
        sample["first_payload_ms"] = json!(start.duration_since(job.started).as_millis());
    }
    pipe.control(json!({"op":"finish","sample":sample})).await
}
