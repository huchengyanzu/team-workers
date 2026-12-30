//! Recipe workflows use the existing SQLite payload and event formats. The
//! scheduler persists a sending marker before submitting a new device job.
mod scheduler;
pub use scheduler::start;

use crate::{
    App,
    api::{Error, Query, Reply, field, ok},
    auth::Actor,
};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use std::collections::{BTreeMap, HashSet};
use tokio::sync::{Mutex, Notify};
use tw_protocol::{epoch, random_bytes, recipe_json, sha256, valid_digest};

#[derive(Default)]
pub struct Service {
    changes: Mutex<()>,
    wake: Notify,
}

#[derive(Serialize, Deserialize)]
struct Run {
    id: String,
    owner: i64,
    name: String,
    key: String,
    digest: String,
    state: String,
    created: f64,
    updated: f64,
    due: f64,
    ttl: u64,
    steps: Vec<Value>,
    history: Vec<Value>,
    count: u64,
    interval: u64,
    iteration: u64,
    #[serde(rename = "_temp_token_id")]
    tid: Option<i64>,
}
impl Run {
    fn active(&self) -> bool {
        matches!(self.state.as_str(), "waiting" | "running" | "cancelling")
    }
    fn visible(&self, a: &Actor) -> bool {
        self.owner == a.id && self.steps.iter().all(|s| a.allows(field(s, "device_id")))
    }
    fn counts(&self) -> Value {
        let mut counts = BTreeMap::new();
        for s in &self.steps {
            *counts.entry(field(s, "state")).or_insert(0) += 1;
        }
        json!(counts)
    }
    fn report(&self, full: bool) -> Value {
        let mut out = json!({"id":self.id,"name":self.name,"state":self.state,"created":self.created,
            "updated":self.updated,"due":self.due,"iteration":self.iteration,"count":self.count,
            "interval":self.interval,"key":self.key,"summary":self.counts()});
        if full {
            let mut steps = self.steps.clone();
            for s in &mut steps {
                if let Some(obj) = s.as_object_mut() {
                    obj.retain(|k, _| !k.starts_with('_'));
                }
            }
            out["steps"] = json!(steps);
            out["history"] = json!(self.history);
        }
        out
    }
    async fn save(&mut self, app: &App, event: &str, detail: &str) -> Result<(), Error> {
        self.updated = epoch();
        let blob = serde_json::to_string(self).map_err(|_| Error::internal())?;
        let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("INSERT INTO workflow_runs(id,owner,request_key,state,updated,payload) VALUES(?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET state=excluded.state,updated=excluded.updated,payload=excluded.payload")
            .bind(&self.id).bind(self.owner).bind(&self.key).bind(&self.state).bind(self.updated).bind(blob).execute(&mut *tx).await?;
        if !event.is_empty() {
            sqlx::query(
                "INSERT INTO workflow_events(owner,stamp,subject,kind,detail) VALUES(?,?,?,?,?)",
            )
            .bind(self.owner)
            .bind(self.updated)
            .bind(&self.id)
            .bind(event)
            .bind(detail)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

fn decode(blob: String) -> Result<Run, Error> {
    serde_json::from_str(&blob).map_err(|_| Error::internal())
}
async fn load(app: &App, owner: i64, id: &str) -> Result<Run, Error> {
    let blob = sqlx::query_scalar("SELECT payload FROM workflow_runs WHERE owner=? AND id=?")
        .bind(owner)
        .bind(id)
        .fetch_optional(&app.db)
        .await?
        .ok_or_else(Error::missing)?;
    decode(blob)
}

pub async fn presence(app: &App, dev: &crate::ws::Device, state: &str) {
    let _ = sqlx::query(
        "INSERT INTO workflow_events(owner,stamp,subject,kind,detail) VALUES(?,?,?,?,'')",
    )
    .bind(dev.owner)
    .bind(epoch())
    .bind(&dev.id)
    .bind(state)
    .execute(&app.db)
    .await;
    app.work.wake.notify_one();
}

async fn events(app: &App, a: &Actor, query: &Query) -> Result<Value, Error> {
    let after = query
        .get("after")
        .map_or(Some(0), |s| s.parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .ok_or_else(|| Error::bad("invalid event cursor"))?;
    let rows=sqlx::query("SELECT seq,stamp,subject,kind,detail FROM workflow_events WHERE owner=? AND seq>? ORDER BY seq LIMIT ?")
        .bind(a.id).bind(after).bind(if a.scope.is_some(){500}else{100}).fetch_all(&app.db).await?;
    let mut allowed = HashSet::new();
    if a.scope.is_some() {
        let subjects = rows
            .iter()
            .map(|r| r.get::<&str, _>("subject"))
            .collect::<HashSet<_>>();
        let runs=sqlx::query_scalar::<_,String>("SELECT payload FROM workflow_runs WHERE owner=? AND id IN (SELECT value FROM json_each(?))")
            .bind(a.id).bind(json!(subjects).to_string()).fetch_all(&app.db).await?;
        for blob in runs {
            let run = decode(blob)?;
            if run.visible(a) {
                allowed.insert(run.id);
            }
        }
    }
    let mut cursor = after;
    let mut events = Vec::new();
    for row in rows {
        cursor = row.get("seq");
        let subject: &str = row.get("subject");
        if !a.allows(subject) && !allowed.contains(subject) {
            continue;
        }
        events.push(json!({"seq":cursor,"stamp":row.get::<f64,_>("stamp"),"subject":subject,"kind":row.get::<&str,_>("kind"),"detail":row.get::<&str,_>("detail")}));
        if events.len() == 100 {
            break;
        }
    }
    Ok(json!({"events":events,"cursor":cursor}))
}

async fn target(
    app: &App,
    owner: i64,
    did: &str,
    recipe: &str,
) -> Result<Option<(String, Value)>, Error> {
    let Some((key, blob)) = sqlx::query_as::<_, (String, String)>(
        "SELECT key_hash,info_json FROM devices WHERE device_id=? AND owner_id=? AND enabled=1",
    )
    .bind(did)
    .bind(owner)
    .fetch_optional(&app.db)
    .await?
    else {
        return Ok(None);
    };
    let info: Value = serde_json::from_str(&blob).map_err(|_| Error::internal())?;
    let identity = if recipe == "health" {
        json!([key])
    } else {
        json!([
            key,
            info["hostname"],
            info["execution"]["user"],
            info["execution"]["elevated"]
        ])
    };
    Ok(Some((sha256(recipe_json(&identity)), info)))
}
fn spec(info: &Value, recipe: &str) -> Option<Value> {
    if recipe == "health" {
        return Some(json!({"version":"1","digest":"health-v1","repeatable":true}));
    }
    let entry = &info["recipes"][recipe];
    (valid_digest(field(entry, "digest")) && matches!(entry["timeout"].as_u64(), Some(1..=86400)))
        .then(|| entry.clone())
}
fn token(value: &Value) -> Result<&str, Error> {
    value
        .as_str()
        .filter(|s| {
            (1..=96).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        })
        .ok_or_else(|| Error::bad("invalid identifier"))
}
fn number(v: &Value, key: &str, default: u64, min: u64, max: u64) -> Result<u64, Error> {
    v.get(key)
        .map_or(Some(default), Value::as_u64)
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| Error::bad(format!("invalid {key}")))
}
fn only(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.keys().all(|k| keys.contains(&k.as_str())))
}

async fn submit(app: &App, a: &Actor, body: &Value, preview: bool) -> Result<Value, Error> {
    if !only(
        body,
        &["name", "key", "steps", "delay", "interval", "count", "ttl"],
    ) {
        return Err(Error::bad("unexpected workflow fields"));
    }
    let key = token(&body["key"])?;
    let digest = sha256(recipe_json(body));
    let prior = sqlx::query_scalar::<_, String>(
        "SELECT payload FROM workflow_runs WHERE owner=? AND request_key=?",
    )
    .bind(a.id)
    .bind(key)
    .fetch_optional(&app.db)
    .await?;
    if let Some(blob) = prior {
        let mut run = decode(blob)?;
        if !run.visible(a) {
            return Err(Error::missing());
        }
        if digest != run.digest {
            return Err(Error::new(
                StatusCode::CONFLICT,
                "request key reused with different data",
            ));
        }
        if !preview && a.scope.is_none() && run.active() && run.tid.take().is_some() {
            run.save(app, "owner_adopted", "").await?;
        }
        return Ok(run.report(true));
    }
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM workflow_runs WHERE owner=? AND state IN ('waiting','running','cancelling')")
        .bind(a.id).fetch_one(&app.db).await?;
    if n >= 64 {
        return Err(Error::busy());
    }
    let steps = body["steps"]
        .as_array()
        .filter(|s| (1..=32).contains(&s.len()))
        .ok_or_else(|| Error::bad("expected 1 to 32 steps"))?;
    let name = body
        .get("name")
        .map_or(Some(key), Value::as_str)
        .filter(|s| (1..=100).contains(&s.trim().chars().count()))
        .ok_or_else(|| Error::bad("invalid name"))?;
    let count = number(body, "count", 1, 1, 365)?;
    let interval = number(
        body,
        "interval",
        0,
        if count > 1 { 60 } else { 0 },
        31_536_000,
    )?;
    let due = epoch() + number(body, "delay", 0, 0, 31_536_000)? as f64;
    let ttl = number(body, "ttl", 86400, 1, 604800)?;
    let mut run = Run {
        id: format!("run-{}", hex::encode(random_bytes::<12>())),
        owner: a.id,
        name: name.into(),
        key: key.into(),
        digest,
        state: "waiting".into(),
        created: epoch(),
        updated: epoch(),
        due,
        ttl,
        steps: Vec::new(),
        history: Vec::new(),
        count,
        interval,
        iteration: 1,
        tid: a.scope.as_ref().map(|s| s.id),
    };
    let mut known = HashSet::new();
    for row in steps {
        if !only(
            row,
            &[
                "id",
                "device_id",
                "recipe",
                "after",
                "when",
                "retries",
                "digest",
                "limits",
            ],
        ) {
            return Err(Error::bad("unexpected step fields"));
        }
        let sid = token(&row["id"])?;
        let did = token(&row["device_id"])?;
        let recipe = token(&row["recipe"])?;
        let after = row.get("after").cloned().unwrap_or(json!([]));
        let when = row.get("when").map_or("success", |_| field(row, "when"));
        if recipe.len() > 64
            || !recipe.as_bytes()[0].is_ascii_alphanumeric()
            || recipe.contains(':')
            || !after.as_array().is_some_and(|deps| {
                deps.len() <= 31
                    && deps
                        .iter()
                        .all(|d| d.as_str().is_some_and(|s| known.contains(s)))
            })
            || !known.insert(sid)
        {
            return Err(Error::bad(
                "unique step id and earlier dependencies required",
            ));
        }
        if !matches!(when, "success" | "failure" | "always")
            || when == "failure" && after == json!([])
        {
            return Err(Error::bad("invalid dependency condition"));
        }
        if !a.allows(did) {
            return Err(Error::missing());
        }
        let (identity, info) = target(app, a.id, did, recipe)
            .await?
            .ok_or_else(Error::missing)?;
        let spec = spec(&info, recipe)
            .filter(|s| {
                row.get("digest")
                    .is_none_or(|digest| s["digest"] == *digest)
            })
            .ok_or_else(|| Error::bad(format!("unknown or changed recipe: {recipe}")))?;
        let retries = number(row, "retries", 0, 0, 3)?;
        if (retries > 0 || count > 1) && spec["repeatable"] != true {
            return Err(Error::bad("device has not declared this recipe repeatable"));
        }
        let limits = row.get("limits").cloned().unwrap_or(json!({}));
        if !only(
            &limits,
            &["min_disk_gb", "max_memory_percent", "max_cpu_percent"],
        ) || limits != json!({}) && recipe != "health"
        {
            return Err(Error::bad("invalid health check limits"));
        }
        for metric in limits.as_object().unwrap().keys() {
            number(
                &limits,
                metric,
                0,
                0,
                if metric == "min_disk_gb" {
                    10_000_000
                } else {
                    100
                },
            )?;
        }
        run.steps.push(json!({"id":sid,"limits":limits,"device_id":did,"recipe":recipe,"version":spec["version"],"digest":spec["digest"],
            "after":after,"when":when,"retries":retries,"attempts":0,"_identity":identity,"state":"waiting"}));
    }
    if preview {
        return Ok(json!({"valid":true}));
    }
    run.save(app, "submitted", name).await?;
    Ok(run.report(true))
}

async fn request(
    app: &App,
    a: &Actor,
    method: &str,
    tail: &[&str],
    body: &Value,
    query: &Query,
) -> Result<Value, Error> {
    match (method, tail) {
        ("POST", [] | ["preview"]) => submit(app, a, body, !tail.is_empty()).await,
        ("GET", ["events"]) => events(app, a, query).await,
        ("GET", []) => {
            let rows = sqlx::query_scalar(
                "SELECT payload FROM workflow_runs WHERE owner=? ORDER BY updated DESC LIMIT ?",
            )
            .bind(a.id)
            .bind(if a.scope.is_some() { 500 } else { 100 })
            .fetch_all(&app.db)
            .await?;
            let mut runs = Vec::new();
            for blob in rows {
                let run = decode(blob)?;
                if run.visible(a) {
                    runs.push(run.report(false));
                }
                if runs.len() >= 100 {
                    break;
                }
            }
            Ok(json!({"runs":runs}))
        }
        ("GET" | "POST", [id]) => {
            let mut run = load(app, a.id, id).await?;
            if !run.visible(a) {
                return Err(Error::missing());
            }
            if method == "POST" {
                if body != &json!({"action":"cancel"}) {
                    return Err(Error::missing());
                }
                if matches!(run.state.as_str(), "waiting" | "running") {
                    run.state = "cancelling".into();
                    for s in &mut run.steps {
                        if let Some(m) = s.as_object_mut() {
                            m.remove("_next");
                        }
                    }
                    run.save(app, "cancelling", "").await?;
                }
            }
            Ok(run.report(true))
        }
        _ => Err(Error::missing()),
    }
}
pub async fn route(
    app: &App,
    a: &Actor,
    method: &str,
    tail: &[&str],
    body: &Value,
    query: &Query,
) -> Reply {
    if method != "POST" {
        return ok(request(app, a, method, tail, body, query).await?);
    }
    let guard = app.work.changes.lock().await;
    let result = request(app, a, method, tail, body, query).await;
    drop(guard);
    app.work.wake.notify_one();
    if !(a.scope.is_some() && result.as_ref().is_err_and(|e| e.0 == StatusCode::NOT_FOUND)) {
        let id = result
            .as_ref()
            .ok()
            .and_then(|v| v["id"].as_str())
            .unwrap_or("-");
        let _ = app
            .audit
            .action(
                a,
                "workflow",
                id,
                a.id,
                &format!("/api/work/{}", tail.join("/")),
                if result.is_ok() { "ok" } else { "fail" },
            )
            .await;
    }
    ok(result?)
}
