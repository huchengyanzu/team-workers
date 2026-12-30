use crate::{
    App,
    api::{Error, Reply, field, ok},
    assist,
    auth::Actor,
    db::now,
    ws::Device,
};
use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::Row;
use std::sync::Arc;
use tw_protocol::{FILE_OPS, TOOLS, VERSION, new_id, sha256, token};

pub fn connection(app: &App, owner: i64, did: &str) -> Result<Arc<Device>, Error> {
    app.connections
        .read()
        .get(did)
        .filter(|c| c.owner == owner && c.live())
        .cloned()
        .ok_or_else(Error::offline)
}

pub async fn owned(app: &App, a: &Actor, shared: bool) -> Result<Vec<Value>, Error> {
    let borrowed = if shared {
        assist::shared(app, a).await?
    } else {
        Default::default()
    };
    let ids = a.scope.as_ref().map(|s| json!(s.devices).to_string());
    let rows=sqlx::query("SELECT device_id,display_name,platform,info_json,last_seen,enabled,owner_id FROM devices
        WHERE (owner_id=?1 AND (?2 IS NULL OR device_id IN (SELECT value FROM json_each(?2))))
        OR (enabled=1 AND device_id IN (SELECT key FROM json_each(?3))) ORDER BY (owner_id=?1) DESC,created_at,rowid")
        .bind(a.id).bind(ids).bind(json!(borrowed).to_string()).fetch_all(&app.db).await?;
    let mut devices = Vec::with_capacity(rows.len());
    for r in rows {
        let id: &str = r.get("device_id");
        let enabled: bool = r.get("enabled");
        let online = enabled && connection(app, r.get("owner_id"), id).is_ok();
        let mut data = json!({"device_id":id,"display_name":r.get::<&str,_>("display_name"),"platform":r.get::<&str,_>("platform"),
            "status":if online{"online"}else{"offline"},"info":serde_json::from_str::<Value>(r.get("info_json")).unwrap_or(json!({})),
            "last_seen":r.get::<&str,_>("last_seen"),"enabled":enabled});
        if let Some(s) = borrowed.get(id) {
            data["shared"] = s.clone();
        }
        devices.push(data);
    }
    Ok(devices)
}
pub async fn list(app: &App, a: &Actor) -> Reply {
    ok(json!({"devices":owned(app,a,true).await?,"hub_version":VERSION,"hub_engine":"rust"}))
}
pub async fn overview(app: &App, a: &Actor) -> Reply {
    let devices = owned(app, a, false).await?;
    let ids = a.scope.as_ref().map(|s| json!(s.devices).to_string());
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tasks WHERE owner_id=? AND created_at>=date('now') AND
        (?2 IS NULL OR device_id IN (SELECT value FROM json_each(?2)))",
    )
    .bind(a.id)
    .bind(ids)
    .fetch_one(&app.db)
    .await?;
    let logs = app.audit.query(a, &Default::default(), 8).await?;
    ok(
        json!({"devices_total":devices.len(),"devices_online":devices.iter().filter(|d|d["status"]=="online").count(),
        "tasks_today":count,"last_logs":logs["rows"]}),
    )
}

fn display_name(data: &Value) -> Result<&str, Error> {
    let name = field(data, "display_name").trim();
    if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
        return Err(Error::bad("显示名不能为空或过长"));
    }
    Ok(name)
}
fn duplicate() -> Error {
    Error::new(StatusCode::CONFLICT, "该显示名已被使用")
}

pub async fn manage(app: &App, a: &Actor, method: &str, tail: &[&str], data: &Value) -> Reply {
    let _guard = app.registration.lock().await;
    let mut close = None;
    let (id, action, detail, result) = match (method, tail) {
        ("POST", []) => {
            let name = display_name(data)?;
            let platform = field(data, "platform").chars().take(64).collect::<String>();
            let id = new_id("dev");
            let key = token();
            let n=sqlx::query("INSERT INTO devices(device_id,display_name,platform,key_hash,last_seen,created_at,owner_id)
                SELECT ?1,?2,?3,?4,?5,?5,?6 WHERE NOT EXISTS(SELECT 1 FROM devices WHERE owner_id=?6 AND display_name=?2)")
                .bind(&id).bind(name).bind(&platform).bind(sha256(&key)).bind(now()).bind(a.id).execute(&app.db).await?.rows_affected();
            if n == 0 {
                app.audit
                    .action(a, "device_create", "-", a.id, "duplicate", "reject")
                    .await?;
                return Err(duplicate());
            }
            let result = json!({"device_id":id,"key":key});
            (
                id,
                "device_create",
                format!("name={name} platform={platform}"),
                result,
            )
        }
        ("POST", [id, "enabled"]) => {
            let value = data["enabled"]
                .as_bool()
                .ok_or_else(|| Error::bad("invalid enabled flag"))?;
            let n = sqlx::query("UPDATE devices SET enabled=? WHERE owner_id=? AND device_id=?")
                .bind(value)
                .bind(a.id)
                .bind(id)
                .execute(&app.db)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(Error::missing());
            }
            if !value {
                close = Some((4001, "disabled"));
            }
            (
                id.to_string(),
                if value {
                    "device_enable"
                } else {
                    "device_disable"
                },
                String::new(),
                json!({"ok":true}),
            )
        }
        ("POST", [id, "key"]) => {
            let key = token();
            let n = sqlx::query("UPDATE devices SET key_hash=? WHERE owner_id=? AND device_id=?")
                .bind(sha256(&key))
                .bind(a.id)
                .bind(id)
                .execute(&app.db)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(Error::missing());
            }
            close = Some((4002, "key reset"));
            (
                id.to_string(),
                "device_key_reset",
                String::new(),
                json!({"key":key}),
            )
        }
        ("POST", [id, "rename"]) => {
            let name = display_name(data)?;
            let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
            let old: String = sqlx::query_scalar(
                "SELECT display_name FROM devices WHERE device_id=? AND owner_id=?",
            )
            .bind(id)
            .bind(a.id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(Error::missing)?;
            let n=sqlx::query("UPDATE devices SET display_name=?1 WHERE owner_id=?2 AND device_id=?3 AND NOT EXISTS
                (SELECT 1 FROM devices WHERE owner_id=?2 AND display_name=?1 AND device_id<>?3)")
                .bind(name).bind(a.id).bind(id).execute(&mut *tx).await?.rows_affected();
            if n == 0 {
                return Err(duplicate());
            }
            tx.commit().await?;
            (
                id.to_string(),
                "device_rename",
                format!("from={old} to={name}"),
                json!({"ok":true,"display_name":name}),
            )
        }
        ("DELETE", [id]) => {
            let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
            let n = sqlx::query("DELETE FROM devices WHERE owner_id=? AND device_id=?")
                .bind(a.id)
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(Error::missing());
            }
            sqlx::query("DELETE FROM tasks WHERE owner_id=? AND device_id=?")
                .bind(a.id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            close = Some((4003, "deleted"));
            (
                id.to_string(),
                "device_delete",
                String::new(),
                json!({"ok":true}),
            )
        }
        _ => return Err(Error::missing()),
    };
    if let Some((code, reason)) = close
        && let Some(dev) = app.connections.read().get(&id)
    {
        dev.disconnect(code, reason);
    }
    drop(_guard);
    app.audit
        .action(a, action, &id, a.id, &detail, "ok")
        .await?;
    ok(result)
}

fn windesk(args: &Value) -> bool {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let Some(map) = args.as_object() else {
        return false;
    };
    let op = field(args, "op");
    let key = field(args, "key");
    let frame = field(args, "frame");
    let within =
        |k: &str, range: std::ops::Range<u64>| args[k].as_u64().is_some_and(|n| range.contains(&n));
    match op {
        "status" => map.len() == 1,
        "shot" => {
            map.len() == 3
                && within("limit", 96..4097)
                && key.len() == 344
                && STANDARD.decode(key).is_ok_and(|v| v.len() == 256)
        }
        _ if frame.len() != 32
            || !frame
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) =>
        {
            false
        }
        "chunk" => map.len() == 3 && within("index", 1..64),
        "invoke" => map.len() == 3 && tw_protocol::valid_digest(key),
        "click" => {
            map.len() == 5
                && tw_protocol::valid_digest(key)
                && within("x", 0..20000)
                && within("y", 0..20000)
        }
        _ => false,
    }
}

pub async fn dispatch(app: &App, a: &Actor, route: &str, data: &Value) -> Reply {
    let id = field(data, "device_id");
    let task = route == "tasks";
    if route == "windesk" && a.session() {
        return Err(Error::denied("control token required"));
    }
    let permission = if task { "exec" } else { route };
    let access = assist::access(app, a, id, permission).await?;
    let tool = if task { field(data, "tool") } else { route };
    let args = data.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let op = field(&args, "op");
    if !args.is_object() || task && !TOOLS.contains(&tool) {
        app.audit
            .action(
                a,
                "task_rejected",
                id,
                access.owner,
                "invalid tool",
                "reject",
            )
            .await?;
        return Err(Error::bad("tool not in whitelist"));
    }
    if task {
        tw_protocol::timeout(&args["timeout"]).map_err(Error::bad)?;
    }
    if !task
        && ((tool == "transfer" && !FILE_OPS.contains(&op))
            || (tool == "windesk" && !windesk(&args)))
    {
        return Err(Error::bad("invalid request"));
    }
    let dev = match connection(app, access.owner, id) {
        Ok(dev) => dev,
        Err(e) => {
            app.audit
                .action(a, "task_dispatch", id, access.owner, tool, "offline")
                .await?;
            return Err(e);
        }
    };
    let info = dev.info();
    if task
        && let Some(mode) = args.get("mode")
        && mode != "current"
        && !(matches!(mode.as_str(), Some("admin" | "desktop" | "normal"))
            && info["execution"]["modes"]
                .as_array()
                .is_some_and(|m| m.contains(mode)))
    {
        return Err(Error::bad("device execution mode unavailable"));
    }
    if tool == "transfer" && info["transfer_version"] != 1 {
        return Err(Error::bad("upgrade the device to use resumable transfers"));
    }
    if tool == "windesk" {
        let cap = &info["windesk"];
        if cap["installed"] != true
            || cap["version"] != 1
            || op != "status" && cap["interactive"] != true
        {
            return Err(Error(
                StatusCode::CONFLICT,
                json!({"error":"WinDesk unavailable","error_code":"windesk_unavailable"}),
            ));
        }
    }
    let action = match route {
        "transfer" => "file_transfer",
        "windesk" => "windesk",
        _ => "task_dispatch",
    };
    let mut detail = if task {
        format!("tool={tool}")
    } else {
        format!("op={op}")
    };
    if access.grant > 0 {
        let subject = if let Some(cmd) = args["command"].as_array() {
            cmd.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            field(&args, "path").to_owned()
        };
        detail = format!("grant#{} {detail} {subject}", access.grant);
    }
    let audit = task || !matches!(op, "read" | "append" | "chunk") || access.grant > 0;
    let result = dev.call(tool, args, access.grant, task).await;
    let success = result
        .as_ref()
        .is_ok_and(|value| task || value["ok"] == true);
    if audit || !success {
        app.audit
            .action(
                a,
                action,
                id,
                access.owner,
                &detail,
                if success { "ok" } else { "fail" },
            )
            .await?;
    }
    ok(result?)
}

pub async fn get_task(app: &App, a: &Actor, id: &str) -> Reply {
    let row=sqlx::query("SELECT t.device_id,t.tool,t.state,t.result_json,t.error,t.owner_id,g.grantee_id,g.ended_at,g.expires_at
        FROM tasks t LEFT JOIN device_grants g ON g.id=t.grant_id AND g.owner_id=t.owner_id
        WHERE t.task_id=? AND (t.owner_id=? OR g.grantee_id=?)")
        .bind(id).bind(a.id).bind(a.id).fetch_optional(&app.db).await?.ok_or_else(Error::missing)?;
    let did: &str = row.get("device_id");
    if !a.allows(did) {
        return Err(Error::missing());
    }
    if row.get::<i64, _>("owner_id") != a.id {
        if a.scope.is_some() {
            return Err(Error::missing());
        }
        if row.get::<Option<&str>, _>("ended_at").is_some()
            || row
                .get::<Option<&str>, _>("expires_at")
                .is_none_or(|t| t <= now().as_str())
            || assist::access(app, a, did, "exec").await.is_err()
        {
            return Err(Error::denied("对方的授权已结束，不能再查看任务结果"));
        }
    }
    ok(
        json!({"task_id":id,"device_id":did,"tool":row.get::<&str,_>("tool"),"state":row.get::<&str,_>("state"),
        "result":serde_json::from_str::<Value>(row.get("result_json")).unwrap_or_default(),"error":row.get::<&str,_>("error")}),
    )
}
