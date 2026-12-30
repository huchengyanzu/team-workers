//! Every request rechecks the account and current grant. The connection
//! registry is never used as a source of permission.
use crate::{
    App,
    api::{Error, Reply, cookie, header_str, ok},
    db::{iso, now},
};
use axum::http::{HeaderMap, StatusCode};
use chrono::{TimeDelta, Utc};
use ring::pbkdf2;
use serde_json::{Value, json};
use sqlx::{Row, sqlite::SqliteRow};
use std::{collections::BTreeSet, num::NonZeroU32};
use tw_protocol::{VERSION, random_bytes, sha256, token};

const ROUNDS: NonZeroU32 = NonZeroU32::new(180_000).unwrap();
const PERMISSIONS: &[&str] = &["basic", "exec", "transfer", "workflow", "plans", "windesk"];

#[derive(Clone)]
pub struct Scope {
    pub id: i64,
    pub devices: BTreeSet<String>,
    pub permissions: Vec<String>,
    pub expires: String,
}

#[derive(Clone)]
pub struct Actor {
    pub id: i64,
    pub name: String,
    pub role: String,
    pub ip: String,
    pub via: &'static str,
    pub scope: Option<Scope>,
}

impl Actor {
    pub fn session(&self) -> bool {
        self.via == "session"
    }
    pub fn need_session(&self) -> Result<(), Error> {
        if self.session() {
            Ok(())
        } else {
            Err(Error::denied("请用管理台登录后操作"))
        }
    }
    pub fn allows(&self, id: &str) -> bool {
        self.scope.as_ref().is_none_or(|s| s.devices.contains(id))
    }
    pub fn summary(&self) -> Value {
        let mut data = json!({"username":self.name,"email":self.name,"id":self.id,"role":self.role,"via":self.via,"hub_version":VERSION,"hub_engine":"rust"});
        if let Some(s) = &self.scope {
            data["scoped"] = json!(true);
            data["expires_at"] = json!(s.expires);
            data["device_count"] = json!(s.devices.len());
            data["permissions"] = json!(s.permissions);
        }
        data
    }
    pub fn authorize(&self, method: &str, path: &[&str]) -> Result<(), Error> {
        let Some(s) = &self.scope else { return Ok(()) };
        let group = match (method, path) {
            ("GET", ["api", "session"]) => return Ok(()),
            ("GET", ["api", "devices" | "overview" | "logs" | "log-actions"]) => "basic",
            ("POST", ["api", "tasks"]) | ("GET", ["api", "tasks", _]) => "exec",
            ("POST", ["api", "transfer"]) | ("GET" | "POST", ["api", "transfers", ..]) => {
                "transfer"
            }
            ("GET" | "POST", ["api", "work", ..]) | ("GET", ["work.html"]) => "workflow",
            ("GET" | "POST", ["api", "plans", ..]) => "plans",
            ("POST", ["api", "windesk"]) => "windesk",
            _ => return Err(Error::denied("临时 Token 无权访问该接口")),
        };
        if !s.permissions.iter().any(|p| p == group) {
            return Err(Error::denied(format!("该临时 Token 未开启 {group} 权限")));
        }
        Ok(())
    }
}

pub fn valid_email(email: &str) -> bool {
    email.len() <= 254
        && !email.chars().any(char::is_whitespace)
        && email
            .split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
}
pub fn check_password(pass: &str) -> Result<(), Error> {
    if pass.chars().count() < 12
        || !pass.chars().any(char::is_uppercase)
        || !pass.chars().any(char::is_lowercase)
        || !pass.chars().any(|c| c.is_ascii_digit())
        || !pass.chars().any(|c| !c.is_alphanumeric())
    {
        return Err(Error::bad(
            "密码至少 12 位，需包含大小写字母、数字和特殊符号",
        ));
    }
    Ok(())
}

pub async fn make_password(pass: String) -> anyhow::Result<(String, String)> {
    Ok(tokio::task::spawn_blocking(move || {
        let salt = random_bytes::<16>();
        let mut out = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ROUNDS,
            &salt,
            pass.as_bytes(),
            &mut out,
        );
        (hex::encode(salt), hex::encode(out))
    })
    .await?)
}
pub async fn verify_password(pass: String, salt: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || {
        let (Ok(salt), Ok(hash)) = (hex::decode(salt), hex::decode(hash)) else {
            return false;
        };
        hash.len() == 32
            && salt.len() == 16
            && pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA256,
                ROUNDS,
                &salt,
                pass.as_bytes(),
                &hash,
            )
            .is_ok()
    })
    .await
    .unwrap_or(false)
}

fn from_row(row: SqliteRow, via: &'static str, ip: &str, scope: Option<Scope>) -> Actor {
    Actor {
        id: row.get("id"),
        name: row.get("username"),
        role: row.get("role"),
        via,
        ip: ip.to_owned(),
        scope,
    }
}

pub async fn authenticate(app: &App, h: &HeaderMap, ip: &str) -> Result<Option<Actor>, Error> {
    let sid = cookie(h, "session");
    let session = app.sessions.lock().lookup(sid);
    if let Some((uid, original_ip)) = session {
        if let Some(row) =
            sqlx::query("SELECT id,username,role FROM users WHERE id=? AND enabled=1")
                .bind(uid)
                .fetch_optional(&app.db)
                .await?
        {
            return Ok(Some(from_row(row, "session", &original_ip, None)));
        }
        app.sessions.lock().destroy(sid);
    }
    let value = header_str(h, "x-control-token");
    if value.is_empty() {
        return Ok(None);
    }
    if let Some(row) =
        sqlx::query("SELECT id,username,role FROM users WHERE control_token=? AND enabled=1")
            .bind(value)
            .fetch_optional(&app.db)
            .await?
    {
        return Ok(Some(from_row(row, "token", ip, None)));
    }
    if !value.starts_with("tw_") {
        return Ok(None);
    }
    let row=sqlx::query("SELECT u.id,u.username,u.role,t.id tid,t.allowed_device_ids,t.permissions,t.expires_at,t.last_used_at
        FROM temp_tokens t JOIN users u ON u.id=t.user_id
        WHERE t.token_hash=? AND t.revoked_at IS NULL AND t.expires_at>? AND u.enabled=1")
        .bind(sha256(value)).bind(now()).fetch_optional(&app.db).await?;
    let Some(row) = row else {
        let record = app.sessions.lock().note_denied(ip);
        if record {
            app.audit
                .anonymous("temp_token_use_denied", "-", ip, "fail")
                .await?;
        }
        return Ok(None);
    };
    let scope = Scope {
        id: row.get("tid"),
        devices: serde_json::from_str(row.get("allowed_device_ids")).unwrap_or_default(),
        permissions: parse_permissions(row.get("permissions")),
        expires: row.get("expires_at"),
    };
    let before = iso(Utc::now() - TimeDelta::seconds(60));
    if row
        .get::<Option<&str>, _>("last_used_at")
        .is_none_or(|s| s < before.as_str())
    {
        sqlx::query("UPDATE temp_tokens SET last_used_at=? WHERE id=? AND (last_used_at IS NULL OR last_used_at<?)")
            .bind(now()).bind(scope.id).bind(before).execute(&app.db).await?;
    }
    Ok(Some(from_row(row, "temp_token", ip, Some(scope))))
}

fn parse_permissions(raw: &str) -> Vec<String> {
    let value: Value = serde_json::from_str(raw).unwrap_or_default();
    permissions(&value, false).unwrap_or_default()
}
pub fn permissions(input: &Value, assist: bool) -> Result<Vec<String>, Error> {
    let possible = if assist {
        &["basic", "exec", "transfer", "windesk"][..]
    } else {
        PERMISSIONS
    };
    let list = input
        .as_array()
        .ok_or_else(|| Error::bad("permissions 格式不正确"))?;
    if list
        .iter()
        .any(|p| p.as_str().is_none_or(|p| !possible.contains(&p)))
    {
        return Err(Error::bad("permissions 格式不正确"));
    }
    if !assist && list.is_empty() {
        return Err(Error::bad("请至少选择 1 项权限"));
    }
    Ok(possible
        .iter()
        .copied()
        .filter(|p| (assist && *p == "basic") || list.iter().any(|v| v == p))
        .map(str::to_owned)
        .collect())
}

pub fn devices(input: &Value) -> Result<BTreeSet<&str>, Error> {
    let bad = || Error::bad("device_ids 格式不正确");
    let list = input.as_array().filter(|v| !v.is_empty()).ok_or_else(bad)?;
    list.iter()
        .map(|id| {
            id.as_str()
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .ok_or_else(bad)
        })
        .collect()
}

pub fn duration(input: &Value) -> Result<(i64, String), Error> {
    let bad = || Error::bad("hours 格式不正确");
    let text = input.as_str().filter(|s| s.len() <= 20).ok_or_else(bad)?;
    let (whole, frac) = text.split_once('.').unwrap_or((text, "0"));
    if whole.is_empty()
        || (whole.len() > 1 && whole.starts_with('0'))
        || frac.len() != 1
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|c| c.is_ascii_digit())
    {
        return Err(bad());
    }
    let seconds = whole
        .parse::<i64>()
        .ok()
        .and_then(|v| v.checked_mul(3600))
        .and_then(|v| v.checked_add(i64::from(frac.as_bytes()[0] - b'0') * 360))
        .filter(|v| *v > 0)
        .ok_or_else(bad)?;
    let expires = TimeDelta::try_seconds(seconds)
        .and_then(|s| Utc::now().checked_add_signed(s))
        .filter(|d| d.timestamp() < 253402300800)
        .ok_or_else(bad)?;
    Ok((seconds, iso(expires)))
}

pub async fn manage(app: &App, a: &Actor, method: &str, tail: &[&str], data: &Value) -> Reply {
    a.need_session()?;
    match (method, tail) {
        ("GET", []) => {
            let rows = sqlx::query("SELECT * FROM temp_tokens WHERE user_id=? ORDER BY id DESC")
                .bind(a.id)
                .fetch_all(&app.db)
                .await?;
            let mut tokens = Vec::new();
            for row in rows {
                let devices: Vec<String> =
                    serde_json::from_str(row.get("allowed_device_ids")).unwrap_or_default();
                let revoked = row.get::<Option<&str>, _>("revoked_at");
                let expires = row.get::<&str, _>("expires_at");
                let remaining = chrono::DateTime::parse_from_rfc3339(expires)
                    .map(|d| d.timestamp() - Utc::now().timestamp())
                    .unwrap_or_default();
                let status = if revoked.is_some() {
                    "revoked"
                } else if remaining <= 0 {
                    "expired"
                } else {
                    "active"
                };
                tokens.push(json!({"id":row.get::<i64,_>("id"),"token_prefix":row.get::<&str,_>("token_prefix"),
                    "created_at":row.get::<&str,_>("created_at"),"expires_at":expires,"revoked_at":revoked,
                    "duration_seconds":row.get::<i64,_>("duration_seconds"),"status":status,
                    "last_used_at":row.get::<Option<&str>,_>("last_used_at"),"ip_created":row.get::<&str,_>("ip_created"),
                    "permissions":parse_permissions(row.get("permissions")),"allowed_device_ids":devices,
                    "device_count":devices.len(),"remaining_seconds":if status=="active"{remaining}else{0}}));
            }
            ok(json!({"tokens":tokens,"server_time":now()}))
        }
        ("POST", []) => {
            let ids = devices(&data["device_ids"])?;
            let perms = permissions(&data["permissions"], false)?;
            let (seconds, expires) = duration(&data["hours"])?;
            let key = format!("tw_{}", token());
            let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
            let n:i64=sqlx::query_scalar("SELECT count(*) FROM devices WHERE owner_id=? AND device_id IN (SELECT value FROM json_each(?))")
                .bind(a.id).bind(json!(ids).to_string()).fetch_one(&mut *tx).await?;
            if n != ids.len() as i64 {
                return Err(Error::missing());
            }
            let id=sqlx::query("INSERT INTO temp_tokens(token_hash,token_prefix,user_id,allowed_device_ids,duration_seconds,created_at,expires_at,ip_created,permissions)
                VALUES(?,?,?,?,?,?,?,?,?)").bind(sha256(&key)).bind(&key[..10]).bind(a.id).bind(json!(ids).to_string())
                .bind(seconds).bind(now()).bind(&expires).bind(&a.ip).bind(json!(perms).to_string()).execute(&mut *tx).await?.last_insert_rowid();
            tx.commit().await?;
            app.audit
                .action(
                    a,
                    "temp_token_issued",
                    &format!("temp_token#{id}"),
                    a.id,
                    &format!(
                        "count={} expires={expires} permissions={}",
                        ids.len(),
                        perms.join(",")
                    ),
                    "ok",
                )
                .await?;
            ok(
                json!({"ok":true,"id":id,"control_token":key,"expires_at":expires,"duration_seconds":seconds,"device_count":ids.len(),"permissions":perms}),
            )
        }
        ("DELETE" | "PATCH", [raw]) => {
            let id = raw
                .parse::<i64>()
                .map_err(|_| Error::bad("invalid temp token id"))?;
            let row = sqlx::query("SELECT user_id,expires_at FROM temp_tokens WHERE id=?")
                .bind(id)
                .fetch_optional(&app.db)
                .await?
                .ok_or_else(Error::missing)?;
            if row.get::<i64, _>(0) != a.id {
                return Err(Error::denied("只能管理自己的临时 Token"));
            }
            let target = format!("temp_token#{id}");
            if method == "DELETE" {
                let revoked:String=sqlx::query_scalar("UPDATE temp_tokens SET revoked_at=coalesce(revoked_at,?) WHERE id=? AND user_id=? RETURNING revoked_at")
                    .bind(now()).bind(id).bind(a.id).fetch_one(&app.db).await?;
                app.audit
                    .action(a, "temp_token_revoked", &target, a.id, "", "ok")
                    .await?;
                return ok(json!({"ok":true,"id":id,"revoked_at":revoked}));
            }
            let perms = permissions(&data["permissions"], false)?;
            let n=sqlx::query("UPDATE temp_tokens SET permissions=? WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?")
                .bind(json!(perms).to_string()).bind(id).bind(a.id).bind(now()).execute(&app.db).await?.rows_affected();
            if n != 1 {
                return Err(Error::new(
                    StatusCode::CONFLICT,
                    "临时 Token 已撤销或已过期，无法修改权限",
                ));
            }
            app.audit
                .action(
                    a,
                    "temp_token_permissions_updated",
                    &target,
                    a.id,
                    &perms.join(","),
                    "ok",
                )
                .await?;
            ok(
                json!({"ok":true,"id":id,"permissions":perms,"expires_at":row.get::<&str,_>(1),"status":"active"}),
            )
        }
        _ => Err(Error::missing()),
    }
}

/// Delayed work re-checks the original token and all devices at dispatch, not
/// just at preview/submission. The owning account must remain enabled too.
pub async fn usable(
    app: &App,
    owner: i64,
    tid: Option<i64>,
    permission: &str,
    ids: &[&str],
) -> Result<bool, Error> {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE id=? AND enabled=1")
        .bind(owner)
        .fetch_one(&app.db)
        .await?;
    if n != 1 {
        return Ok(false);
    }
    let Some(tid) = tid else { return Ok(true) };
    let Some((perms,allowed))=sqlx::query_as::<_,(String,String)>(
        "SELECT permissions,allowed_device_ids FROM temp_tokens WHERE id=? AND user_id=? AND expires_at>? AND revoked_at IS NULL")
        .bind(tid).bind(owner).bind(now()).fetch_optional(&app.db).await? else {return Ok(false)};
    let allowed: BTreeSet<String> = serde_json::from_str(&allowed).unwrap_or_default();
    Ok(parse_permissions(&perms).iter().any(|p| p == permission)
        && ids.iter().all(|did| allowed.contains(*did)))
}

pub async fn stopped(app: &App, owner: i64, tid: Option<i64>, target: &str) -> String {
    if let Some(id) = tid {
        if let Ok(Some(u)) = sqlx::query("SELECT id,username,role FROM users WHERE id=?")
            .bind(owner)
            .fetch_optional(&app.db)
            .await
        {
            let a = from_row(u, "token", "-", None);
            let _ = app
                .audit
                .action(
                    &a,
                    "temp_token_job_stopped",
                    target,
                    owner,
                    &format!("temp_token#{id}"),
                    "blocked",
                )
                .await;
        }
        format!("临时 Token #{id} 已失效或权限已收回，停止继续下发")
    } else {
        "账号已失效".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_tenths_not_float() {
        assert_eq!(duration(&json!("0.1")).unwrap().0, 360);
        for bad in [
            json!(0.1),
            json!("00.1"),
            json!("0"),
            json!("1."),
            json!("99999999999999999999"),
            json!("1.00"),
        ] {
            assert!(duration(&bad).is_err());
        }
    }
    #[test]
    fn no_implicit_permissions() {
        assert!(parse_permissions("null").is_empty());
        assert!(parse_permissions("[1]").is_empty());
        assert_eq!(
            parse_permissions(r#"["exec","basic","exec"]"#),
            ["basic", "exec"]
        );
        assert!(permissions(&json!(["workflow"]), true).is_err());
    }
}
