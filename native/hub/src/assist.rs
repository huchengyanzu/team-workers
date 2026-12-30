//! A shared device stays under its original owner. Only an active grant may
//! supply the owner id, and only the associated grantee can see borrowed tasks.
use crate::{
    App,
    api::{Error, Reply, field, ok},
    auth::{self, Actor},
    db::{iso, now},
};
use axum::http::StatusCode;
use chrono::{TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::Row;
use std::collections::BTreeMap;
use tw_protocol::{sha256, token};

const ACTIVE:&str="SELECT g.id,g.owner_id,o.username,g.expires_at,g.permissions,d.device_id
 FROM device_grants g JOIN users o ON o.id=g.owner_id JOIN users u ON u.id=g.grantee_id
 JOIN devices d ON d.owner_id=g.owner_id AND d.enabled=1 AND d.device_id IN (SELECT value FROM json_each(g.device_ids))
 WHERE g.grantee_id=? AND g.ended_at IS NULL AND g.expires_at>? AND o.enabled=1 AND u.enabled=1";

#[derive(Clone, Copy)]
pub struct Access {
    pub owner: i64,
    pub grant: i64,
}

pub async fn access(app: &App, a: &Actor, did: &str, permission: &str) -> Result<Access, Error> {
    if !a.allows(did) {
        return Err(Error::missing());
    }
    let own: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM devices WHERE device_id=? AND owner_id=?")
            .bind(did)
            .bind(a.id)
            .fetch_optional(&app.db)
            .await?;
    if let Some(enabled) = own {
        if !enabled && a.scope.is_some() {
            return Err(Error::missing());
        }
        return Ok(Access {
            owner: a.id,
            grant: 0,
        });
    }
    if a.scope.is_some() {
        return Err(Error::missing());
    }
    let rows = sqlx::query(&format!(
        "{ACTIVE} AND d.device_id=? ORDER BY g.expires_at DESC"
    ))
    .bind(a.id)
    .bind(now())
    .bind(did)
    .fetch_all(&app.db)
    .await?;
    for row in &rows {
        let permissions: Vec<String> =
            serde_json::from_str(row.get("permissions")).unwrap_or_default();
        if permissions.iter().any(|p| p == permission) {
            return Ok(Access {
                owner: row.get("owner_id"),
                grant: row.get("id"),
            });
        }
    }
    if let Some(r) = rows.first() {
        app.audit
            .action(
                a,
                "assist_denied",
                did,
                r.get("owner_id"),
                permission,
                "reject",
            )
            .await?;
        return Err(Error::denied("对方没有授权该操作"));
    }
    Err(Error::missing())
}

pub async fn shared(app: &App, a: &Actor) -> Result<BTreeMap<String, Value>, Error> {
    let mut out = BTreeMap::new();
    if a.scope.is_some() {
        return Ok(out);
    }
    let rows = sqlx::query(&format!("{ACTIVE} ORDER BY g.expires_at DESC"))
        .bind(a.id)
        .bind(now())
        .fetch_all(&app.db)
        .await?;
    for r in rows {
        let info=out.entry(r.get::<String,_>("device_id")).or_insert_with(||json!({
            "owner":r.get::<&str,_>("username"),"expires_at":r.get::<&str,_>("expires_at"),"permissions":[]}));
        let perms: Vec<String> = serde_json::from_str(r.get("permissions")).unwrap_or_default();
        let list = info["permissions"].as_array_mut().unwrap();
        for p in perms {
            if !list.iter().any(|v| *v == p) {
                list.push(json!(p));
            }
        }
    }
    Ok(out)
}

async fn overview(app: &App, a: &Actor) -> Reply {
    let raw = sqlx::query(
        "SELECT id,note,permissions,created_at,expires_at FROM assist_requests
        WHERE requester_id=? AND state='pending' AND expires_at>? ORDER BY id DESC",
    )
    .bind(a.id)
    .bind(now())
    .fetch_all(&app.db)
    .await?;
    let requests:Vec<_>=raw.iter().map(|r|json!({"id":r.get::<i64,_>(0),"note":r.get::<&str,_>(1),
        "permissions":serde_json::from_str::<Value>(r.get(2)).unwrap_or_default(),"created_at":r.get::<&str,_>(3),
        "expires_at":r.get::<&str,_>(4)})).collect();
    let mut result = json!({"server_time":now(),"requests":requests});
    for (side, mine, other) in [
        ("given", "owner_id", "grantee_id"),
        ("received", "grantee_id", "owner_id"),
    ] {
        let rows=sqlx::query(&format!("SELECT g.*,u.username other,(g.ended_at IS NULL AND g.expires_at>?) active
            FROM device_grants g JOIN users u ON u.id=g.{other} WHERE g.{mine}=? ORDER BY active DESC,g.id DESC LIMIT 100"))
            .bind(now()).bind(a.id).fetch_all(&app.db).await?;
        let mut grants = Vec::new();
        let mut inactive = 0;
        for r in rows {
            let active: bool = r.get("active");
            if !active {
                inactive += 1;
                if inactive > 20 {
                    break;
                }
            }
            let devices: Vec<(String, String)> = sqlx::query_as(
                "SELECT x.value,coalesce(d.display_name,'已删除的设备')
                FROM json_each(?) x LEFT JOIN devices d ON d.device_id=x.value AND d.owner_id=?",
            )
            .bind(r.get::<&str, _>("device_ids"))
            .bind(r.get::<i64, _>("owner_id"))
            .fetch_all(&app.db)
            .await?;
            let devices: Vec<_> = devices
                .into_iter()
                .map(|(id, name)| json!({"device_id":id,"display_name":name}))
                .collect();
            grants.push(json!({"id":r.get::<i64,_>("id"),"with":r.get::<&str,_>("other"),"active":active,"devices":devices,
                "permissions":serde_json::from_str::<Value>(r.get("permissions")).unwrap_or_default(),
                "created_at":r.get::<&str,_>("created_at"),"expires_at":r.get::<&str,_>("expires_at"),
                "ended_at":r.get::<Option<&str>,_>("ended_at"),"ended_by_me":r.get::<Option<i64>,_>("ended_by").map(|v|v==a.id)}));
        }
        result[side] = json!(grants);
    }
    ok(result)
}

pub async fn manage(app: &App, a: &Actor, method: &str, tail: &[&str], data: &Value) -> Reply {
    a.need_session()?;
    match (method, tail) {
        ("GET", []) => overview(app, a).await,
        ("POST", ["requests"]) => {
            let note = data
                .get("note")
                .map_or(Some(""), Value::as_str)
                .filter(|s| s.chars().count() <= 200)
                .ok_or_else(|| Error::bad("说明最多 200 字"))?;
            let perms = auth::permissions(data.get("permissions").unwrap_or(&json!([])), true)?;
            let code = token();
            let expires = iso(Utc::now() + TimeDelta::hours(24));
            let row=sqlx::query("INSERT INTO assist_requests(code_hash,requester_id,note,permissions,created_at,expires_at)
                SELECT ?1,?2,?3,?4,?5,?6 WHERE (SELECT count(*) FROM assist_requests WHERE requester_id=?2 AND state='pending' AND expires_at>?5)<20")
                .bind(sha256(&code)).bind(a.id).bind(note.trim()).bind(json!(perms).to_string()).bind(now()).bind(&expires)
                .execute(&app.db).await?;
            if row.rows_affected() != 1 {
                return Err(Error::busy());
            }
            let id = row.last_insert_rowid();
            app.audit
                .action(
                    a,
                    "assist_requested",
                    &format!("assist#{id}"),
                    0,
                    &perms.join(","),
                    "ok",
                )
                .await?;
            ok(json!({"id":id,"code":code,"expires_at":expires}))
        }
        ("POST", [op @ ("accept" | "lookup" | "decline")]) => {
            let code = field(data, "code");
            let bad = || {
                Error::new(
                    StatusCode::NOT_FOUND,
                    "链接无效、已使用或已过期，请让对方重新生成",
                )
            };
            if code.len() != 43 {
                return Err(bad());
            }
            let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
            let r=sqlx::query("SELECT r.*,u.username requester FROM assist_requests r JOIN users u ON u.id=r.requester_id
                WHERE r.code_hash=? AND r.state='pending' AND r.expires_at>? AND u.enabled=1")
                .bind(sha256(code)).bind(now()).fetch_optional(&mut *tx).await?.ok_or_else(bad)?;
            let uid: i64 = r.get("requester_id");
            let id: i64 = r.get("id");
            if uid == a.id {
                return Err(Error::bad("请把链接发给设备的主人"));
            }
            if *op == "lookup" {
                tx.commit().await?;
                return ok(
                    json!({"requester":r.get::<&str,_>("requester"),"note":r.get::<&str,_>("note"),
                    "permissions":serde_json::from_str::<Value>(r.get("permissions")).unwrap_or_default(),
                    "created_at":r.get::<&str,_>("created_at"),"expires_at":r.get::<&str,_>("expires_at")}),
                );
            }
            sqlx::query("UPDATE assist_requests SET state=? WHERE id=?")
                .bind(if *op == "decline" {
                    "declined"
                } else {
                    "accepted"
                })
                .bind(id)
                .execute(&mut *tx)
                .await?;
            if *op == "decline" {
                tx.commit().await?;
                app.audit
                    .action(a, "assist_declined", &format!("assist#{id}"), uid, "", "ok")
                    .await?;
                return ok(json!({"ok":true}));
            }
            let ids = auth::devices(&data["device_ids"])?;
            let perms = auth::permissions(&data["permissions"], true)?;
            let (duration, expires) = auth::duration(&data["hours"])?;
            if ids.len() > 32 || duration > 86400 {
                return Err(Error::bad("单次协助最多 32 台设备、24 小时"));
            }
            let n:i64=sqlx::query_scalar("SELECT count(*) FROM devices WHERE owner_id=? AND enabled=1 AND device_id IN (SELECT value FROM json_each(?))")
                .bind(a.id).bind(json!(ids).to_string()).fetch_one(&mut *tx).await?;
            if n != ids.len() as i64 {
                return Err(Error::missing());
            }
            let grant=sqlx::query("INSERT INTO device_grants(owner_id,grantee_id,device_ids,permissions,created_at,expires_at) VALUES(?,?,?,?,?,?)")
                .bind(a.id).bind(uid).bind(json!(ids).to_string()).bind(json!(perms).to_string()).bind(now()).bind(&expires)
                .execute(&mut *tx).await?.last_insert_rowid();
            tx.commit().await?;
            app.audit
                .action(
                    a,
                    "assist_granted",
                    &format!("grant#{grant}"),
                    uid,
                    &format!(
                        "devices={} permissions={} expires={expires}",
                        json!(ids),
                        perms.join(",")
                    ),
                    "ok",
                )
                .await?;
            ok(
                json!({"ok":true,"id":grant,"grantee":r.get::<&str,_>("requester"),"expires_at":expires,"permissions":perms}),
            )
        }
        ("DELETE", ["requests" | "grants", id]) => {
            let id = id.parse::<i64>().map_err(|_| Error::missing())?;
            if tail[0] == "requests" {
                let n=sqlx::query("UPDATE assist_requests SET state='cancelled' WHERE id=? AND requester_id=? AND state='pending'")
                    .bind(id).bind(a.id).execute(&app.db).await?.rows_affected();
                if n == 0 {
                    return Err(Error::missing());
                }
                app.audit
                    .action(a, "assist_canceled", &format!("assist#{id}"), 0, "", "ok")
                    .await?;
            } else {
                let other:i64=sqlx::query_scalar("UPDATE device_grants SET ended_at=?1,ended_by=?2 WHERE id=?3 AND ?2 IN (owner_id,grantee_id)
                    AND ended_at IS NULL AND expires_at>?1 RETURNING CASE WHEN ?2=owner_id THEN grantee_id ELSE owner_id END")
                    .bind(now()).bind(a.id).bind(id).fetch_optional(&app.db).await?.ok_or_else(Error::missing)?;
                app.audit
                    .action(a, "assist_ended", &format!("grant#{id}"), other, "", "ok")
                    .await?;
            }
            ok(json!({"ok":true}))
        }
        _ => Err(Error::missing()),
    }
}
