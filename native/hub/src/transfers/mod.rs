//! Durable transfer queue. The Hub routes opaque frames to the other member of
//! a single authenticated attempt. Never persist signalling data or peer keys.
mod attempt;

use crate::{
    App,
    api::{Error, Reply, field, ok},
    auth::{self, Actor},
    devices,
};
use attempt::{Attempt, Idle};
use axum::http::StatusCode;
use parking_lot::RwLock;
use serde_json::{Value, json};
use sqlx::{Sqlite, SqliteConnection};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, Notify},
    task::{JoinHandle, JoinSet},
};
use tw_protocol::{epoch, random_bytes, recipe_json, sha256};

#[derive(Default)]
pub struct Service {
    attempts: RwLock<HashMap<String, Arc<Attempt>>>,
    idle: RwLock<HashMap<String, Idle>>,
    changes: Mutex<()>,
    wake: Notify,
}

fn public(mut j: Value) -> Value {
    if let Some(map) = j.as_object_mut() {
        map.retain(|k, _| !k.starts_with('_'));
    }
    j
}
fn decode(s: String) -> Result<Value, Error> {
    serde_json::from_str::<Value>(&s)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(Error::internal)
}
fn visible(a: &Actor, j: &Value) -> bool {
    ["source", "target"]
        .iter()
        .all(|role| a.allows(field(&j[*role], "device_id")))
}
fn endpoint(v: &Value, devices: &[Value]) -> Result<Value, Error> {
    let name = field(v, "device_id");
    let path = field(v, "path");
    if name.is_empty() || path.trim().is_empty() || path.len() > 4096 || path.contains('\0') {
        return Err(Error::bad("invalid device or path"));
    }
    let key = name.to_lowercase();
    let mut matches: Vec<_> = devices.iter().filter(|d| d["device_id"] == name).collect();
    if matches.is_empty() {
        matches = devices
            .iter()
            .filter(|d| field(d, "display_name").to_lowercase() == key)
            .collect();
    }
    if matches.is_empty() {
        matches = devices
            .iter()
            .filter(|d| match key.as_str() {
                "home" => matches!(field(d, "display_name"), "家里的电脑" | "家里电脑"),
                "company" => matches!(field(d, "display_name"), "公司的电脑" | "公司电脑"),
                "mac" => matches!(
                    field(d, "platform").to_lowercase().as_str(),
                    "mac" | "darwin" | "macos"
                ),
                _ => false,
            })
            .collect();
    }
    if matches.len() != 1 || matches[0]["enabled"] != true {
        return Err(Error::bad("设备不存在、已停用或重名，请用设备 ID"));
    }
    Ok(json!({"device_id":matches[0]["device_id"],"path":path}))
}
fn pending(j: &Value) -> bool {
    matches!(field(j, "state"), "queued" | "running" | "paused")
        || j["cleanup_pending"] == true
        || j["_retain"].as_f64().unwrap_or(0.) > 0.
}
async fn save(db: &mut SqliteConnection, j: &mut Value) -> Result<(), Error> {
    j["updated"] = json!(epoch());
    sqlx::query(
        "UPDATE transfer_jobs SET state=?,updated=?,pending=?,payload=? WHERE id=? AND owner=?",
    )
    .bind(field(j, "state"))
    .bind(j["updated"].as_f64())
    .bind(pending(j))
    .bind(j.to_string())
    .bind(field(j, "id"))
    .bind(j["_owner"].as_i64())
    .execute(db)
    .await?;
    Ok(())
}
async fn submit(app: &App, a: &Actor, body: &Value) -> Result<Value, Error> {
    let devices = devices::owned(app, a, false).await?;
    let source = endpoint(&body["source"], &devices)?;
    let list = body["targets"]
        .as_array()
        .filter(|v| (1..=32).contains(&v.len()))
        .ok_or_else(|| Error::bad("expected 1–32 targets"))?;
    let targets = list
        .iter()
        .map(|v| endpoint(v, &devices))
        .collect::<Result<Vec<_>, _>>()?;
    if targets.contains(&source)
        || targets
            .iter()
            .map(Value::to_string)
            .collect::<HashSet<_>>()
            .len()
            != targets.len()
    {
        return Err(Error::bad("duplicate target or same source and target"));
    }
    let route = body
        .get("route")
        .map_or(Some("auto"), Value::as_str)
        .filter(|s| matches!(*s, "auto" | "direct" | "relay"))
        .ok_or_else(|| Error::bad("invalid route"))?;
    let limit = body
        .get("limit_bps")
        .map_or(Some(0), Value::as_u64)
        .filter(|n| *n <= 1 << 50)
        .ok_or_else(|| Error::bad("invalid limit_bps"))?;
    let key = body["key"].as_str().filter(|s| !s.is_empty());
    if !body["key"].is_null() && (!body["key"].is_string() || field(body, "key").len() > 128) {
        return Err(Error::bad("invalid key"));
    }
    let common = json!({"source":source,"requested_route":route,"limit_bps":limit,"overwrite":body["overwrite"]==true,"ack_risk":body["ack_risk"]==true});
    let hash = sha256(recipe_json(&json!([common, targets])));
    let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(key) = key {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload FROM transfer_jobs WHERE owner=? AND request_key=? ORDER BY rowid",
        )
        .bind(a.id)
        .bind(key)
        .fetch_all(&mut *tx)
        .await?;
        if !rows.is_empty() {
            let mut old = rows
                .into_iter()
                .map(decode)
                .collect::<Result<Vec<_>, _>>()?;
            if old.iter().any(|j| !visible(a, j)) {
                return Err(Error::missing());
            }
            if old[0]["_digest"] != hash {
                return Err(Error::bad("request key reused with different data"));
            }
            if a.scope.is_none() {
                for j in &mut old {
                    if !j["_temp_token_id"].is_null() {
                        j["_temp_token_id"] = Value::Null;
                        save(&mut tx, j).await?;
                    }
                }
            }
            tx.commit().await?;
            return Ok(json!({"transfers":old.into_iter().map(public).collect::<Vec<_>>()}));
        }
    }
    let live=sqlx::query_scalar::<Sqlite,String>("SELECT payload FROM transfer_jobs WHERE owner=? AND state IN ('queued','running','paused')")
        .bind(a.id).fetch_all(&mut *tx).await?.into_iter().map(decode).collect::<Result<Vec<_>,_>>()?;
    let mut jobs = Vec::new();
    for target in targets {
        if let Some(other) = live.iter().find(|j| j["target"] == target) {
            if key.is_none() && other["_digest"] == hash && visible(a, other) {
                jobs.push(public(other.clone()));
                continue;
            }
            return Err(Error::bad("目标已有传输任务"));
        }
        let mut identities = json!({});
        for item in [&source, &target] {
            let id = field(item, "device_id");
            let identity: String = sqlx::query_scalar(
                "SELECT key_hash FROM devices WHERE owner_id=? AND device_id=? AND enabled=1",
            )
            .bind(a.id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(Error::missing)?;
            identities[id] = json!(identity);
        }
        let id = format!("tx-{}", hex::encode(random_bytes::<12>()));
        let ts = epoch();
        let mut j = json!({"id":id,"target":target,"key":key,"route":null,"state":"queued","bytes":0,"total":0,
            "speed_bps":0,"relay_bytes":0,"error":"","verified":false,"attempts":0,"cleanup_pending":false,"created":ts,"updated":ts,
            "_owner":a.id,"_identities":identities,"_digest":hash,"_expires":ts+86400.,"_temp_token_id":a.scope.as_ref().map(|s|s.id)});
        j.as_object_mut()
            .unwrap()
            .extend(common.as_object().unwrap().clone());
        sqlx::query("INSERT INTO transfer_jobs(id,owner,state,updated,request_key,pending,payload) VALUES(?,?,'queued',?,?,1,?)")
            .bind(id).bind(a.id).bind(ts).bind(key).bind(j.to_string()).execute(&mut *tx).await?;
        jobs.push(public(j));
    }
    tx.commit().await?;
    Ok(json!({"transfers":jobs}))
}

async fn control(app: &App, a: &Actor, id: &str, op: &str) -> Result<Value, Error> {
    let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
    let raw: String =
        sqlx::query_scalar("SELECT payload FROM transfer_jobs WHERE owner=? AND id=?")
            .bind(a.id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(Error::missing)?;
    let mut j = decode(raw)?;
    if !visible(a, &j) {
        return Err(Error::missing());
    }
    let valid = matches!(
        (op, field(&j, "state")),
        ("pause", "queued" | "running")
            | ("resume", "paused")
            | ("retry", "failed")
            | ("cancel", "queued" | "running" | "paused" | "failed")
    );
    if !valid || j["cleanup_pending"] == true {
        return Err(Error::new(StatusCode::CONFLICT, "invalid transfer state"));
    }
    j["speed_bps"] = json!(0);
    match op {
        "pause" => j["state"] = json!("paused"),
        "cancel" => {
            j["state"] = json!("canceled");
            j["cleanup_pending"] = json!(j["attempts"].as_u64().unwrap_or_default() > 0);
            j["_retain"] = json!(0);
        }
        _ => {
            let busy:i64=sqlx::query_scalar("SELECT count(*) FROM transfer_jobs WHERE owner=? AND id<>? AND state IN ('queued','running','paused')
                AND json_extract(payload,'$.target.device_id')=? AND json_extract(payload,'$.target.path')=?")
                .bind(a.id).bind(id).bind(field(&j["target"],"device_id")).bind(field(&j["target"],"path")).fetch_one(&mut *tx).await?;
            if busy > 0 {
                return Err(Error::new(StatusCode::CONFLICT, "目标已有传输任务"));
            }
            for k in [
                "_retry",
                "_webrtc",
                "_relay",
                "_due",
                "_retain",
                "_started",
                "fallback",
                "diagnostics",
            ] {
                j.as_object_mut().unwrap().remove(k);
            }
            j["state"] = json!("queued");
            j["error"] = json!("");
            j["route"] = Value::Null;
            j["_expires"] = json!(epoch() + 86400.);
            j["_temp_token_id"] = json!(a.scope.as_ref().map(|s| s.id));
        }
    }
    save(&mut tx, &mut j).await?;
    tx.commit().await?;
    for attempt in app
        .transfers
        .attempts
        .read()
        .values()
        .filter(|x| x.id == id)
    {
        attempt.stop.cancel();
    }
    Ok(public(j))
}

pub async fn route(app: &App, a: &Actor, method: &str, tail: &[&str], data: &Value) -> Reply {
    match (method, tail) {
        ("GET", []) => {
            let rows=sqlx::query_scalar::<_,String>("SELECT payload FROM transfer_jobs WHERE owner=? ORDER BY updated DESC,rowid DESC LIMIT 500")
                .bind(a.id).fetch_all(&app.db).await?;
            let mut jobs = Vec::new();
            for row in rows {
                let j = decode(row)?;
                if visible(a, &j) {
                    jobs.push(public(j));
                }
                if jobs.len() >= 100 {
                    break;
                }
            }
            ok(json!({"transfers":jobs}))
        }
        ("GET", [id]) => {
            let raw =
                sqlx::query_scalar("SELECT payload FROM transfer_jobs WHERE id=? AND owner=?")
                    .bind(id)
                    .bind(a.id)
                    .fetch_optional(&app.db)
                    .await?
                    .ok_or_else(Error::missing)?;
            let j = decode(raw)?;
            if !visible(a, &j) {
                return Err(Error::missing());
            }
            ok(public(j))
        }
        ("POST", _) => {
            let guard = app.transfers.changes.lock().await;
            let result = match tail {
                [] => submit(app, a, data).await,
                [id, action] => control(app, a, id, action).await,
                _ => Err(Error::missing()),
            };
            drop(guard);
            if result.is_ok() {
                app.transfers.wake.notify_one();
            }
            if !(a.scope.is_some() && result.as_ref().is_err_and(|e| e.0 == StatusCode::NOT_FOUND))
            {
                app.audit
                    .action(
                        a,
                        "transfer_job",
                        tail.first().copied().unwrap_or("-"),
                        a.id,
                        tail.get(1).copied().unwrap_or("submit"),
                        if result.is_ok() { "ok" } else { "fail" },
                    )
                    .await?;
            }
            ok(result?)
        }
        _ => Err(Error::missing()),
    }
}

pub async fn start(app: &App) -> anyhow::Result<JoinHandle<()>> {
    sqlx::query("UPDATE transfer_jobs SET state='queued',payload=json_set(payload,'$.state','queued','$.speed_bps',0)
                 WHERE pending=1 AND state='running'").execute(&app.db).await?;
    let app = app.clone();
    Ok(tokio::spawn(async move {
        let mut active = JoinSet::new();
        loop {
            if let Err(error) = tick(&app, &mut active).await {
                eprintln!("transfer queue: {error:?}");
            }
            tokio::select! {
                _=app.shutdown.cancelled()=>break,
                _=app.transfers.wake.notified()=>{},
                Some(result)=active.join_next()=>{if let Err(error)=result{eprintln!("transfer worker: {error}");}},
                _=tokio::time::sleep(Duration::from_millis(500))=>{}
            }
        }
        while active.join_next().await.is_some() {}
    }))
}

async fn tick(app: &App, active: &mut JoinSet<()>) -> Result<(), Error> {
    let _guard = app.transfers.changes.lock().await;
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT payload FROM transfer_jobs WHERE pending=1 AND state<>'paused' ORDER BY rowid",
    )
    .fetch_all(&app.db)
    .await?;
    for raw in rows {
        let mut j = decode(raw)?;
        if app
            .transfers
            .attempts
            .read()
            .values()
            .any(|x| x.id == j["id"])
        {
            continue;
        }
        let now = epoch();
        if j["_retain"].as_f64().is_some_and(|t| t > 0. && t <= now) {
            j["_retain"] = json!(0);
            j["cleanup_pending"] = json!(true);
            save(&mut *app.db.acquire().await?, &mut j).await?;
        }
        if j["state"] == "queued" && j["_expires"].as_f64().is_none_or(|t| t <= now) {
            j["state"] = json!("failed");
            j["error"] = json!("queue expired");
            j["cleanup_pending"] = json!(j["attempts"] != 0);
            save(&mut *app.db.acquire().await?, &mut j).await?;
        }
        let cleanup = j["cleanup_pending"] == true;
        if (!cleanup && j["state"] != "queued") || j["_due"].as_f64().is_some_and(|t| t > now) {
            continue;
        }
        let owner = j["_owner"].as_i64().ok_or_else(Error::internal)?;
        let ids = [
            field(&j["source"], "device_id"),
            field(&j["target"], "device_id"),
        ];
        let tid = j["_temp_token_id"].as_i64();
        if !cleanup && !auth::usable(app, owner, tid, "transfer", &ids).await? {
            j["state"] = json!("failed");
            j["error"] = json!(auth::stopped(app, owner, tid, field(&j, "id")).await);
            save(&mut *app.db.acquire().await?, &mut j).await?;
            continue;
        }
        let target = devices::connection(app, owner, ids[1]).ok();
        let source = devices::connection(app, owner, ids[0]).ok();
        let Some(target) = target else {
            continue;
        };
        if !cleanup && source.is_none() {
            continue;
        }
        let source = source.filter(|s| !cleanup && !Arc::ptr_eq(s, &target));
        let mut problem = None;
        for dev in std::iter::once(&target).chain(source.iter()) {
            let key: Option<String> = sqlx::query_scalar(
                "SELECT key_hash FROM devices WHERE owner_id=? AND device_id=? AND enabled=1",
            )
            .bind(owner)
            .bind(&dev.id)
            .fetch_optional(&app.db)
            .await?;
            if key.is_none() || j["_identities"][&dev.id] != json!(key) {
                problem = Some("device identity changed");
            }
            if dev.info()["file_jobs"] != 1 {
                problem = Some("两端都需要支持设备间传输的客户端");
            }
        }
        if let Some(reason) = problem {
            j["cleanup_pending"] = json!(false);
            j["cleanup_error"] = json!(reason);
            if !cleanup {
                j["state"] = json!("failed");
                j["error"] = json!(reason);
            }
            save(&mut *app.db.acquire().await?, &mut j).await?;
            continue;
        }
        if std::iter::once(&target).chain(source.iter()).any(|d| {
            app.transfers
                .attempts
                .read()
                .values()
                .filter(|a| a.includes(d))
                .count()
                >= 2
        }) {
            continue;
        }
        let (attempt, events) = match Attempt::create(app, &mut j, target, source, cleanup) {
            Ok(pair) => pair,
            Err(reason) => {
                j["state"] = json!("failed");
                j["error"] = json!(reason);
                save(&mut *app.db.acquire().await?, &mut j).await?;
                continue;
            }
        };
        save(&mut *app.db.acquire().await?, &mut j).await?;
        let a = Arc::new(attempt);
        app.transfers
            .attempts
            .write()
            .insert(a.nonce.clone(), a.clone());
        let ctx = app.clone();
        active.spawn(async move {
            a.run(&ctx, j, events).await;
            ctx.transfers.attempts.write().remove(&a.nonce);
            ctx.transfers.wake.notify_one();
        });
    }
    Ok(())
}
