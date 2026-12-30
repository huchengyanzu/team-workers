use super::{Run, load, spec, target};
use crate::{
    App,
    api::{Error, field},
    auth, devices,
    ws::Device,
};
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};
use tokio::task::{JoinHandle, JoinSet};
use tw_protocol::epoch;

const MAX_IN_FLIGHT: usize = 8;
type Key = (String, usize);
type Pending = JoinSet<(Key, i64, Value)>;

fn done(state: &str) -> bool {
    matches!(
        state,
        "ok" | "failed" | "unknown" | "cancelled" | "blocked" | "skipped" | "timeout"
    )
}
fn patch(step: &mut Value, v: Value) {
    if let (Some(dest), Value::Object(fields)) = (step.as_object_mut(), v) {
        dest.extend(fields);
    }
}
fn reject(step: &mut Value, message: &str) {
    let state = if step["job_id"].is_string() {
        "unknown"
    } else {
        "blocked"
    };
    patch(step, json!({"state":state,"error":message}));
}
fn due(step: &Value, key: &str, now: f64) -> bool {
    step[key].as_f64().is_none_or(|t| t <= now)
}

fn health(step: &mut Value, info: &Value) {
    let mut violations = Vec::new();
    if let Some(limits) = step["limits"].as_object() {
        for (key, threshold) in limits {
            let min = key == "min_disk_gb";
            let actual = if min {
                &info["disk_free_gb"]
            } else {
                &info["health"][key.trim_start_matches("max_")]
            };
            match (actual.as_f64(), threshold.as_f64()) {
                (Some(n), Some(limit)) if (min && n >= limit) || (!min && n <= limit) => {}
                (Some(_), Some(_)) => {
                    violations.push(format!("{key}: {actual} (limit {threshold})"))
                }
                _ => violations.push(format!("{key}: unavailable")),
            }
        }
    }
    let attempts = step["attempts"].as_u64().unwrap_or(0) + 1;
    step["attempts"] = json!(attempts);
    if !violations.is_empty() && attempts <= step["retries"].as_u64().unwrap_or(0) {
        patch(step, json!({"state":"retry","_next":epoch()+20.}));
        return;
    }
    let mut output = json!({});
    for key in [
        "client_version",
        "health",
        "disk_free_gb",
        "platform",
        "arch",
        "cpu_count",
    ] {
        if let Some(v) = info.get(key) {
            output[key] = v.clone();
        }
    }
    step["output"] = output;
    step["state"] = json!(if violations.is_empty() {
        "ok"
    } else {
        "failed"
    });
    if !violations.is_empty() {
        step["error"] = json!(violations.join(", "));
    }
}

async fn start_job(conn: &Device, s: &mut Value, timeout: u64) {
    let now = epoch();
    let args = json!({"recipe":s["recipe"],"digest":s["digest"]});
    let reply = match conn.call("start_job", args, 0, true).await {
        Ok(v) => v,
        Err(e) if e.0 == StatusCode::CONFLICT && e.1["task_id"].is_null() => {
            s["state"] = json!("offline");
            return;
        }
        Err(e) if e.0 == StatusCode::TOO_MANY_REQUESTS && e.1["task_id"].is_null() => {
            patch(s, json!({"state":"busy","_next":now+2.}));
            return;
        }
        Err(e) => e.1,
    };
    let result = &reply["result"];
    if result["error_code"] == "concurrency_limit" {
        patch(s, json!({"state":"busy","_next":now+2.}));
    } else if !result.is_object() {
        patch(
            s,
            json!({"state":"unknown","error":"submission unconfirmed","task_id":reply["task_id"]}),
        );
    } else if result["ok"] != true || field(result, "job_id").is_empty() {
        let error = result["error"]
            .as_str()
            .unwrap_or("launch rejected")
            .chars()
            .take(300)
            .collect::<String>();
        patch(s, json!({"state":"failed","error":error}));
    } else {
        let attempts = s["attempts"].as_u64().unwrap_or(0) + 1;
        patch(
            s,
            json!({"state":"running","task_id":reply["task_id"],"job_id":result["job_id"],
            "attempts":attempts,"_start":now,"_deadline":now+timeout as f64+600.,"_next":now}),
        );
    }
}

async fn poll(conn: &Device, s: &mut Value, cancel: bool) {
    let now = epoch();
    let args = json!({"job_id":s["job_id"]});
    let result = if cancel {
        s["_cancel_next"] = json!(now + 5.);
        conn.call("cancel_job", args, 0, true)
            .await
            .ok()
            .map(|mut v| v["result"].take())
    } else {
        conn.call("query_job", args, 0, false).await.ok()
    };
    let Some(result) = result.filter(|v| v.is_object() && v["status"] != "running") else {
        let interval = 1.
            + ((now - s["_start"].as_f64().unwrap_or(now)) / 30.)
                .floor()
                .clamp(0., 9.);
        s["_next"] = json!(now + interval);
        return;
    };
    if result["ok"] != true || result["job_id"] != s["job_id"] {
        patch(
            s,
            json!({"state":"unknown","error":"device lost job state"}),
        );
        return;
    }
    let attempts = s["attempts"].as_u64().unwrap_or(1);
    if result["status"] == "failed" && !cancel && attempts <= s["retries"].as_u64().unwrap_or(0) {
        s.as_object_mut().unwrap().remove("job_id");
        patch(
            s,
            json!({"state":"retry","_next":now+2f64.powi(attempts.min(3) as i32)}),
        );
        return;
    }
    let state = match field(&result, "status") {
        "finished" => "ok",
        "failed" => "failed",
        "timeout" => "timeout",
        "cancelled" => "cancelled",
        _ => "unknown",
    };
    let output = |key| field(&result, key).chars().take(4096).collect::<String>();
    patch(
        s,
        json!({"state":state,"exit_code":result["exit_code"],"output":{"stdout":output("stdout"),"stderr":output("stderr")}}),
    );
}

fn finish(run: &mut Run, disabled: bool) -> (String, bool) {
    let statuses = run
        .steps
        .iter()
        .map(|s| field(s, "state"))
        .collect::<HashSet<_>>();
    let revoked = run.steps.iter().any(|s| s["_revoked"] == true);
    let outcome = if statuses.contains("unknown") {
        "unknown"
    } else if statuses.contains("cancelled") {
        "cancelled"
    } else if revoked {
        "blocked"
    } else if statuses.iter().any(|s| !matches!(*s, "ok" | "skipped")) {
        "failed"
    } else {
        "ok"
    };
    run.history.push(
        json!({"iteration":run.iteration,"state":outcome,"time":epoch(),"summary":run.counts()}),
    );
    if !disabled
        && !revoked
        && run.state != "cancelling"
        && outcome != "unknown"
        && run.iteration < run.count
    {
        run.iteration += 1;
        run.state = "waiting".into();
        run.due = epoch() + run.interval as f64;
        for s in &mut run.steps {
            if let Some(obj) = s.as_object_mut() {
                for key in [
                    "error",
                    "output",
                    "job_id",
                    "exit_code",
                    "_next",
                    "_deadline",
                    "task_id",
                    "_cancel_next",
                    "_check",
                    "_start",
                    "_sent",
                ] {
                    obj.remove(key);
                }
            }
            patch(s, json!({"state":"waiting","attempts":0}));
        }
        (format!("iteration_{outcome}"), false)
    } else {
        run.state = outcome.into();
        (run.state.clone(), revoked)
    }
}

fn dependencies(s: &mut Value, states: &HashMap<String, String>) -> bool {
    let Some(after) = s["after"].as_array() else {
        reject(s, "invalid dependencies");
        return false;
    };
    let deps = after
        .iter()
        .filter_map(|id| states.get(id.as_str()?).map(String::as_str))
        .collect::<Vec<_>>();
    if deps.len() != after.len() {
        reject(s, "invalid dependencies");
        return false;
    }
    if !deps.iter().all(|state| done(state)) {
        return false;
    }
    if s["when"] == "success" && deps.iter().any(|state| *state != "ok") {
        s["state"] = json!("blocked");
        return false;
    }
    if s["when"] == "failure"
        && !deps
            .iter()
            .any(|state| matches!(*state, "failed" | "timeout"))
    {
        s["state"] = json!("skipped");
        return false;
    }
    true
}

fn deny(s: &mut Value, tid: Option<i64>) {
    let error = tid.map_or_else(
        || "account disabled".into(),
        |id| format!("临时 Token #{id} 已失效或权限已收回，停止继续下发"),
    );
    patch(s, json!({"state":"blocked","error":error,"_revoked":true}));
}

async fn tick(
    app: &App,
    run: &mut Run,
    active: &mut HashSet<Key>,
    pending: &mut Pending,
) -> Result<(), Error> {
    if !run.active() {
        return Ok(());
    }
    let owner = run.owner;
    let enabled = auth::usable(app, owner, None, "workflow", &[]).await?;
    let allowed = if let Some(tid) = run.tid {
        let ids = run
            .steps
            .iter()
            .map(|s| field(s, "device_id"))
            .collect::<Vec<_>>();
        auth::usable(app, owner, Some(tid), "workflow", &ids).await?
    } else {
        enabled
    };
    let cancel = run.state == "cancelling";
    let now = epoch();
    let states: HashMap<String, String> = run
        .steps
        .iter()
        .map(|s| (field(s, "id").into(), field(s, "state").into()))
        .collect();
    let mut changed = false;
    for i in 0..run.steps.len() {
        let key = (run.id.clone(), i);
        let s = &mut run.steps[i];
        if done(field(s, "state")) || active.contains(&key) {
            continue;
        }
        let job = s["job_id"].is_string();
        if s["state"] == "sending" {
            patch(
                s,
                json!({"state":"unknown","error":"Hub restarted during submission"}),
            );
            changed = true;
            continue;
        }
        if !enabled {
            reject(s, "account disabled");
            changed = true;
            continue;
        }
        if !job {
            if cancel {
                s["state"] = json!("cancelled");
                changed = true;
                continue;
            }
            if !allowed {
                deny(s, run.tid);
                changed = true;
                continue;
            }
            if run.due > now {
                continue;
            }
            if run.due + (run.ttl as f64) < now {
                patch(
                    s,
                    json!({"state":"timeout","error":"queue deadline exceeded"}),
                );
                changed = true;
                continue;
            }
            let prev = s["state"].clone();
            if !dependencies(s, &states) {
                changed |= s["state"] != prev;
                continue;
            }
            if !due(s, "_next", now) {
                continue;
            }
            if s["state"] == "offline"
                && !due(s, "_check", now)
                && devices::connection(app, owner, field(s, "device_id")).is_err()
            {
                continue;
            }
        } else {
            if due(s, "_deadline", now) {
                reject(s, "job result unavailable");
                changed = true;
                continue;
            }
            if !due(s, if cancel { "_cancel_next" } else { "_next" }, now) {
                continue;
            }
        }
        if active.len() >= MAX_IN_FLIGHT {
            continue;
        }
        let did = field(s, "device_id").to_owned();
        let recipe = field(s, "recipe").to_owned();
        let Some((_, info)) = target(app, owner, &did, &recipe)
            .await?
            .filter(|(identity, _)| s["_identity"] == *identity)
        else {
            reject(s, "device disabled or identity changed");
            changed = true;
            continue;
        };
        let Ok(conn) = devices::connection(app, owner, &did) else {
            if job {
                s["_next"] = json!(now + 2.);
            } else {
                patch(s, json!({"state":"offline","_check":now+10.}));
            }
            changed = true;
            continue;
        };
        let mut timeout = 0;
        if !job {
            let Some(meta) = spec(&info, &recipe).filter(|meta| meta["digest"] == s["digest"])
            else {
                reject(s, "recipe changed");
                changed = true;
                continue;
            };
            if recipe == "health" {
                health(s, &info);
                changed = true;
                continue;
            }
            timeout = meta["timeout"].as_u64().unwrap_or(0);
            s["state"] = json!("sending");
        }
        let step_id = field(s, "id").to_owned();
        if run.state == "waiting" {
            run.state = "running".into();
            run.save(app, "running", "").await?;
        }
        if !job {
            run.save(app, "sending", &step_id).await?;
        }
        let mut step = run.steps[i].clone();
        let tid = run.tid;
        let ctx = app.clone();
        let deadline = run.due + run.ttl as f64;
        active.insert(key.clone());
        pending.spawn(async move {
            if job {
                poll(&conn, &mut step, cancel).await;
            } else if !auth::usable(&ctx, owner, tid, "workflow", &[&did])
                .await
                .unwrap_or(false)
            {
                deny(&mut step, tid);
            } else if epoch() > deadline {
                patch(
                    &mut step,
                    json!({"state":"timeout","error":"queue deadline exceeded"}),
                );
            } else {
                start_job(&conn, &mut step, timeout).await;
            }
            (key, owner, step)
        });
    }
    if run.steps.iter().all(|s| done(field(s, "state"))) {
        let (event, revoked) = finish(run, !enabled);
        let name = run.name.clone();
        run.save(app, &event, &name).await?;
        if revoked {
            auth::stopped(app, owner, run.tid, &run.id).await;
        }
    } else if changed {
        let changed = run.steps.iter().any(|s| {
            states
                .get(field(s, "id"))
                .is_none_or(|old| old != field(s, "state"))
        });
        if run.state == "waiting" && run.due <= now {
            run.state = "running".into();
        }
        run.save(app, if changed { "progress" } else { "" }, "")
            .await?;
    }
    Ok(())
}

async fn launch(app: &App, active: &mut HashSet<Key>, pending: &mut Pending) -> Result<(), Error> {
    let rows = sqlx::query_as::<_, (String, i64)>(
        "SELECT id,owner FROM workflow_runs
        WHERE state IN ('waiting','running','cancelling') ORDER BY updated",
    )
    .fetch_all(&app.db)
    .await?;
    for (id, owner) in rows {
        let _guard = app.work.changes.lock().await;
        let mut run = load(app, owner, &id).await?;
        if let Err(e) = tick(app, &mut run, active, pending).await {
            eprintln!("workflow scheduling failed: {e:?}");
        }
    }
    Ok(())
}

async fn apply(app: &App, (id, index): Key, owner: i64, step: Value) -> Result<(), Error> {
    let _guard = app.work.changes.lock().await;
    let mut run = load(app, owner, &id).await?;
    if !run.active() {
        return Ok(());
    }
    let prev = run.steps.get_mut(index).ok_or_else(Error::internal)?;
    let event = if prev["state"] != step["state"] {
        format!("step_{}", field(&step, "state"))
    } else {
        String::new()
    };
    let step_id = field(&step, "id").to_owned();
    *prev = step;
    run.save(app, &event, &step_id).await
}

pub fn start(app: &App) -> JoinHandle<()> {
    let app = app.clone();
    tokio::spawn(async move {
        let mut active = HashSet::new();
        let mut pending = Pending::new();
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _=app.shutdown.cancelled()=>return,
                Some(result)=pending.join_next()=>{
                    match result{
                        Ok((key,owner,step))=>{
                            active.remove(&key);
                            if let Err(e)=apply(&app,key,owner,step).await{eprintln!("workflow receipt failed: {e:?}");}
                        }
                        Err(e)=>eprintln!("workflow worker failed: {e}"),
                    }
                }
                _=app.work.wake.notified()=>{},
                _=interval.tick()=>{},
            }
            if let Err(e) = launch(&app, &mut active, &mut pending).await {
                eprintln!("workflow scheduler error: {e:?}");
            }
        }
    })
}
