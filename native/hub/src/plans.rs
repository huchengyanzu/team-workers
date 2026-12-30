//! Single-use approvals. Selection, hostname and command are bound to the
//! preview. A retry is safe only for a pre-dispatch, offline response.
use crate::{
    App,
    api::{Error, Reply, field, ok},
    auth::{self, Actor},
    devices,
};
use axum::http::StatusCode;
use futures_util::{StreamExt, stream};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::{Duration, Instant},
};
use tokio::{sync::Semaphore, time::sleep};
use tw_protocol::{random_bytes, sha256, sorted_json};

pub struct Service {
    records: Mutex<HashMap<String, Plan>>,
    workers: Semaphore,
}
impl Default for Service {
    fn default() -> Self {
        Self {
            records: Mutex::default(),
            workers: Semaphore::new(4),
        }
    }
}
struct Plan {
    owner: i64,
    deadline: Instant,
    state: &'static str,
    digest: String,
    items: Vec<Value>,
    results: Vec<Value>,
    denied: bool,
}
impl Plan {
    fn snapshot(&self, id: &str) -> Value {
        let mut summary = BTreeMap::new();
        for item in &self.results {
            *summary.entry(field(item, "state")).or_insert(0) += 1;
        }
        let mut out = json!({"plan_id":id,"state":self.state,"digest":self.digest,"items":self.items,"results":self.results,"summary":summary});
        if self.state == "pending" {
            out["expires_in"] = json!(
                self.deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs_f64()
                    .round() as u64
            );
        }
        out
    }
    fn live(&self) -> bool {
        matches!(self.state, "pending" | "running")
    }
}

type Groups = BTreeMap<String, Vec<(usize, Value)>>;
fn prune(records: &mut HashMap<String, Plan>) {
    let now = Instant::now();
    records.retain(|_, p| p.state == "running" || p.deadline > now);
}

async fn preview(app: &App, actor: &Actor, body: &Value) -> Result<Value, Error> {
    let rows = body["items"]
        .as_array()
        .filter(|list| (1..=32).contains(&list.len()))
        .ok_or_else(|| Error::bad("expected 1 to 32 operations"))?;
    let devices = devices::owned(app, actor, false).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        if !row.as_object().is_some_and(|r| {
            r.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "device_id"
                        | "hostname"
                        | "command"
                        | "timeout"
                        | "mode"
                        | "effect"
                        | "retries"
                )
            })
        }) {
            return Err(Error::bad("invalid plan fields"));
        }
        let did = field(row, "device_id");
        let device = devices
            .iter()
            .find(|d| d["device_id"] == did)
            .ok_or_else(Error::missing)?;
        let hostname = field(&device["info"], "hostname");
        if hostname.is_empty() || row.get("hostname").is_some_and(|v| v != hostname) {
            return Err(Error(
                StatusCode::CONFLICT,
                json!({"error":"hostname unavailable or changed","device_id":did}),
            ));
        }
        let cmd = &row["command"];
        let effect = field(row, "effect");
        let timeout = row.get("timeout").cloned().unwrap_or(json!(60));
        let mode = row.get("mode").map_or("current", |_| field(row, "mode"));
        let retries = row.get("retries").map_or(Some(0), Value::as_u64);
        if !cmd.as_array().is_some_and(|args| {
            args.first()
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
                && args
                    .iter()
                    .all(|arg| arg.as_str().is_some_and(|s| !s.contains('\0')))
        }) || !matches!(mode, "current" | "normal" | "admin" | "desktop")
            || !(1..=512).contains(&effect.trim().chars().count())
            || !matches!(retries, Some(0..=2))
            || !matches!(tw_protocol::timeout(&timeout), Ok(Some(_)))
        {
            return Err(Error::bad(
                "invalid command, effect, mode, timeout or retries",
            ));
        }
        items.push(
            json!({"device_id":did,"display_name":device["display_name"],"hostname":hostname,
            "effect":effect,"command":cmd,"timeout":timeout,"mode":mode,"retries":retries}),
        );
    }
    let id = format!("plan-{}", hex::encode(random_bytes::<12>()));
    let digest = sha256(sorted_json(&json!([actor.id, id, items]), false));
    let mut records = app.plans.records.lock();
    prune(&mut records);
    if records.values().filter(|p| p.live()).count() >= 256
        || records
            .values()
            .filter(|p| p.live() && p.owner == actor.id)
            .count()
            >= 16
    {
        return Err(Error::busy());
    }
    let mut history = records
        .iter()
        .filter(|(_, p)| p.owner == actor.id && !p.live())
        .map(|(id, p)| (p.deadline, id.clone()))
        .collect::<Vec<_>>();
    history.sort();
    for (_, id) in history.iter().rev().skip(31) {
        records.remove(id);
    }
    let plan = Plan {
        owner: actor.id,
        deadline: Instant::now() + Duration::from_secs(600),
        state: "pending",
        digest,
        items,
        results: Vec::new(),
        denied: false,
    };
    let response = plan.snapshot(&id);
    records.insert(id, plan);
    Ok(response)
}

fn access(app: &App, a: &Actor, id: &str, decision: Option<&Value>) -> Result<Value, Error> {
    let mut records = app.plans.records.lock();
    prune(&mut records);
    let p = records
        .get_mut(id)
        .filter(|p| p.owner == a.id && p.items.iter().all(|v| a.allows(field(v, "device_id"))))
        .ok_or_else(|| Error::new(StatusCode::NOT_FOUND, "plan missing or expired"))?;
    let Some(body) = decision else {
        return Ok(p.snapshot(id));
    };
    if p.state != "pending" {
        return Err(Error::new(StatusCode::CONFLICT, "already decided"));
    }
    if body["digest"] != p.digest
        || !body.as_object().is_some_and(|r| {
            r.keys()
                .all(|key| matches!(key.as_str(), "digest" | "decision" | "only"))
        })
    {
        return Err(Error::bad("plan digest mismatch"));
    }
    let mut selected = p
        .items
        .iter()
        .map(|v| field(v, "device_id"))
        .collect::<HashSet<_>>();
    if let Some(only) = body.get("only") {
        let invalid = || Error::bad("selection must be a nonempty subset of the previewed devices");
        let list = only
            .as_array()
            .filter(|list| body["decision"] == "确认" && !list.is_empty())
            .ok_or_else(invalid)?;
        selected = list
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| selected.contains(s))
                    .ok_or_else(invalid)
            })
            .collect::<Result<_, _>>()?;
    }
    match field(body, "decision") {
        "取消" => p.state = "cancelled",
        "确认" => {
            let mut groups = Groups::new();
            for (i, item) in p.items.iter().enumerate() {
                let did = field(item, "device_id");
                let queued = selected.contains(did);
                p.results.push(json!({"device_id":did,"index":i,"attempts":0,"state":if queued{"queued"}else{"skipped"}}));
                if queued {
                    groups
                        .entry(did.to_owned())
                        .or_default()
                        .push((i, item.clone()));
                }
            }
            p.state = "running";
            let ctx = app.clone();
            let mut actor = a.clone();
            actor.ip = "-".into();
            let key = id.to_owned();
            tokio::spawn(async move {
                tokio::select! {_=ctx.shutdown.cancelled()=>{},_=run(&ctx,&actor,&key,groups)=>{}}
            });
        }
        _ => return Err(Error::bad("expected 确认 or 取消")),
    }
    Ok(p.snapshot(id))
}

pub async fn route(app: &App, a: &Actor, method: &str, tail: &[&str], body: &Value) -> Reply {
    let result = match (method, tail) {
        ("POST", []) => preview(app, a, body).await,
        ("POST" | "GET", [id]) => access(app, a, id, (method == "POST").then_some(body)),
        _ => return Err(Error::missing()),
    };
    if method == "POST"
        && !(a.scope.is_some() && result.as_ref().is_err_and(|e| e.0 == StatusCode::NOT_FOUND))
    {
        let value = result.as_ref().ok();
        let (action, target, detail) = if tail.is_empty() {
            (
                "plan_preview",
                value.map_or("-", |v| field(v, "plan_id")),
                value.map_or("", |v| field(v, "digest")),
            )
        } else {
            (
                "plan_decision",
                tail[0],
                value.map_or("rejected", |v| field(v, "state")),
            )
        };
        let _ = app
            .audit
            .action(
                a,
                action,
                target,
                a.id,
                detail,
                if result.is_ok() { "ok" } else { "fail" },
            )
            .await;
    }
    ok(result?)
}

fn update(app: &App, id: &str, i: usize, data: Value) {
    let mut plans = app.plans.records.lock();
    if let Some(result) = plans.get_mut(id).and_then(|p| p.results.get_mut(i)) {
        for (k, v) in data.as_object().unwrap() {
            result[k] = v.clone();
        }
    }
}

async fn run(app: &App, a: &Actor, id: &str, groups: Groups) {
    stream::iter(groups)
        .for_each_concurrent(32, |(_, steps)| async move {
            let mut proceed = true;
            for (i, item) in steps {
                let outcome = if proceed {
                    dispatch(app, a, id, i, item).await.unwrap_or_else(
                        |_| json!({"state":"unknown","error":"dispatch interrupted"}),
                    )
                } else {
                    json!({"state":"blocked","error":"previous step did not succeed"})
                };
                proceed = outcome["state"] == "ok";
                update(app, id, i, outcome);
            }
        })
        .await;
    if let Some(p) = app.plans.records.lock().get_mut(id) {
        p.state = "finished";
        p.deadline = Instant::now() + Duration::from_secs(3600);
    }
}

async fn dispatch(app: &App, a: &Actor, id: &str, i: usize, item: Value) -> Result<Value, Error> {
    let tid = a.scope.as_ref().map(|scope| scope.id);
    let did = field(&item, "device_id");
    let args = json!({"command":item["command"],"timeout":item["timeout"],"mode":item["mode"],"ack_risk":true});
    let mut attempt = 0;
    let mut answer = loop {
        let permit = app
            .plans
            .workers
            .acquire()
            .await
            .map_err(|_| Error::internal())?;
        if !auth::usable(app, a.id, tid, "plans", &[did]).await? {
            let log = app
                .plans
                .records
                .lock()
                .get_mut(id)
                .is_some_and(|p| !std::mem::replace(&mut p.denied, true));
            let reason = if log {
                auth::stopped(app, a.id, tid, id).await
            } else {
                "permission revoked".into()
            };
            return Ok(json!({"state":"denied","error":reason}));
        }
        attempt += 1;
        update(
            app,
            id,
            i,
            json!({"state":"dispatching","attempts":attempt}),
        );
        let outcome = match devices::connection(app, a.id, did) {
            Ok(device) => {
                if device.info()["hostname"] != item["hostname"] {
                    return Ok(json!({"state":"denied","error":"hostname changed"}));
                }
                device.call("exec", args.clone(), 0, true).await
            }
            Err(e) => Err(e),
        };
        let task = outcome
            .as_ref()
            .map_or_else(|e| field(&e.1, "task_id"), |v| field(v, "task_id"));
        let _ = app
            .audit
            .action(
                a,
                "plan_dispatch",
                did,
                a.id,
                &format!("{id} {task}"),
                if outcome.is_ok() { "ok" } else { "fail" },
            )
            .await;
        drop(permit);
        match outcome {
            Ok(v) => break v,
            Err(e)
                if e.0 == StatusCode::CONFLICT
                    && task.is_empty()
                    && attempt <= item["retries"].as_u64().unwrap_or(0) =>
            {
                sleep(Duration::from_secs(1 << (attempt - 1))).await;
            }
            Err(e) => {
                return Ok(
                    json!({"state":if e.0==StatusCode::CONFLICT{"offline"}else if !e.1["task_id"].is_null(){"unknown"}else{"failed"},
                            "error":e.1["error"],"task_id":e.1["task_id"]}),
                );
            }
        }
    };
    let task = field(&answer, "task_id").to_owned();
    update(app, id, i, json!({"state":"running","task_id":task}));
    let deadline =
        Instant::now() + Duration::from_secs_f64(item["timeout"].as_f64().unwrap_or(60.) + 30.);
    while matches!(field(&answer, "state"), "timeout" | "dispatched" | "queued") {
        if Instant::now() > deadline {
            return Ok(json!({"state":"unknown"}));
        }
        sleep(Duration::from_secs(1)).await;
        let (state, result, error): (String, String, String) = sqlx::query_as(
            "SELECT state,result_json,error FROM tasks WHERE task_id=? AND owner_id=?",
        )
        .bind(&task)
        .bind(a.id)
        .fetch_one(&app.db)
        .await?;
        answer = json!({"state":state,"result":serde_json::from_str::<Value>(&result).unwrap_or_default(),"error":error});
    }
    let out = &answer["result"];
    let state = if out["ok"] == true && out["exit_code"] == 0 {
        "ok"
    } else if answer["state"] == "failed" && out.is_null() {
        "unknown"
    } else {
        "failed"
    };
    let reason = out["error"]
        .as_str()
        .unwrap_or_else(|| field(&answer, "error"))
        .chars()
        .take(512)
        .collect::<String>();
    Ok(json!({"state":state,"exit_code":out["exit_code"],"error":reason}))
}
