use crate::{
    App,
    api::{Error, Reply, field, ok, with_cookie},
    auth::{self, Actor},
    db::now,
};
use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::Row;
use tw_protocol::token;

pub async fn change_password(app: &App, a: &Actor, data: &Value) -> Reply {
    a.need_session()?;
    let (salt, hash): (String, String) =
        sqlx::query_as("SELECT salt,password_hash FROM users WHERE id=?")
            .bind(a.id)
            .fetch_one(&app.db)
            .await?;
    if !auth::verify_password(field(data, "old_password").to_owned(), salt, hash.clone()).await {
        app.audit
            .action(a, "password_change", "", 0, "旧密码错误", "fail")
            .await?;
        return Err(Error::new(StatusCode::UNAUTHORIZED, "当前密码不正确"));
    }
    let pass = field(data, "new_password");
    auth::check_password(pass)?;
    let (salt, digest) = auth::make_password(pass.to_owned())
        .await
        .map_err(|_| Error::internal())?;
    let res = sqlx::query(
        "UPDATE users SET salt=?,password_hash=? WHERE id=? AND password_hash=? AND enabled=1",
    )
    .bind(salt)
    .bind(digest)
    .bind(a.id)
    .bind(hash)
    .execute(&app.db)
    .await?;
    if res.rows_affected() != 1 {
        return Err(Error::denied("登录已失效"));
    }
    app.sessions.lock().revoke(a.id);
    app.audit
        .action(a, "password_change", "", a.id, "", "ok")
        .await?;
    with_cookie(
        ok(json!({"ok":true,"message":"密码已修改，请重新登录"}))?,
        "session",
        "",
        app.secure,
        Some(0),
    )
}

fn masked(token: &str) -> String {
    let n = token.chars().count();
    if n <= 12 {
        return "***".into();
    }
    format!(
        "{}…{}",
        token.chars().take(6).collect::<String>(),
        token.chars().skip(n - 4).collect::<String>()
    )
}

pub async fn manage(app: &App, a: &Actor, method: &str, tail: &[&str], data: &Value) -> Reply {
    if a.role != "admin" {
        return Err(Error::denied("仅管理员可管理用户"));
    }
    if method != "GET" {
        a.need_session()?;
    }
    match (method, tail) {
        ("GET", []) => {
            let rows=sqlx::query("SELECT id,username,role,enabled,created_at,email,control_token FROM users ORDER BY id").fetch_all(&app.db).await?;
            let users:Vec<_>=rows.iter().map(|r|{
                let id:i64=r.get("id");
                let key=if id==a.id{masked(r.get("control_token"))}else{String::new()};
                json!({"id":id,"username":r.get::<&str,_>("username"),"email":r.get::<&str,_>("email"),
                    "role":r.get::<&str,_>("role"),"enabled":r.get::<bool,_>("enabled"),
                    "created_at":r.get::<&str,_>("created_at"),"control_token":key})
            }).collect();
            ok(json!({"users":users}))
        }
        ("POST", []) => {
            let name = data
                .get("email")
                .or_else(|| data.get("username"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            if !auth::valid_email(&name) {
                return Err(Error::bad("邮箱格式不正确"));
            }
            let pass = field(data, "password");
            auth::check_password(pass)?;
            let (salt, hash) = auth::make_password(pass.to_owned())
                .await
                .map_err(|_| Error::internal())?;
            let key = token();
            let result=sqlx::query("INSERT OR IGNORE INTO users(username,email,salt,password_hash,control_token,created_at)
                VALUES(?,?,?,?,?,?)").bind(&name).bind(&name).bind(salt).bind(hash).bind(&key).bind(now()).execute(&app.db).await?;
            if result.rows_affected() != 1 {
                return Err(Error::bad("该邮箱已被注册"));
            }
            let id = result.last_insert_rowid();
            app.audit
                .action(a, "user_create", &name, 0, "role=user", "ok")
                .await?;
            ok(json!({"ok":true,"user":{"id":id,"email":name,"role":"user","control_token":key}}))
        }
        ("GET" | "POST", [uid, "token"]) => {
            let id = uid
                .parse::<i64>()
                .map_err(|_| Error::bad("invalid user id"))?;
            if id != a.id {
                return Err(Error::denied("只能管理自己的控制 Token"));
            }
            let key: String = if method == "GET" {
                sqlx::query_scalar("SELECT control_token FROM users WHERE id=?")
                    .bind(id)
                    .fetch_one(&app.db)
                    .await?
            } else {
                sqlx::query_scalar(
                    "UPDATE users SET control_token=? WHERE id=? RETURNING control_token",
                )
                .bind(token())
                .bind(id)
                .fetch_one(&app.db)
                .await?
            };
            app.audit
                .action(
                    a,
                    if method == "GET" {
                        "user_token_view"
                    } else {
                        "user_token_reset"
                    },
                    &a.name,
                    0,
                    "",
                    "ok",
                )
                .await?;
            ok(json!({"ok":true,"email":a.name,"control_token":key}))
        }
        ("POST", [uid, "password"]) => {
            let id = uid
                .parse::<i64>()
                .map_err(|_| Error::bad("invalid user id"))?;
            if id == a.id {
                return Err(Error::denied("请先验证当前密码"));
            }
            let pass = field(data, "new_password");
            auth::check_password(pass)?;
            let (salt, hash) = auth::make_password(pass.to_owned())
                .await
                .map_err(|_| Error::internal())?;
            let name: String = sqlx::query_scalar(
                "UPDATE users SET salt=?,password_hash=? WHERE id=? RETURNING username",
            )
            .bind(salt)
            .bind(hash)
            .bind(id)
            .fetch_optional(&app.db)
            .await?
            .ok_or_else(Error::missing)?;
            app.sessions.lock().revoke(id);
            app.audit
                .action(a, "user_password_set", &name, 0, "", "ok")
                .await?;
            ok(json!({"ok":true}))
        }
        ("DELETE", [uid]) | ("POST", [uid, "enabled"]) => {
            let id = uid
                .parse::<i64>()
                .map_err(|_| Error::bad("invalid user id"))?;
            let delete = method == "DELETE";
            let enable = !delete
                && data["enabled"]
                    .as_bool()
                    .ok_or_else(|| Error::bad("invalid enabled flag"))?;
            let _lock = app.registration.lock().await;
            let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
            let (name, role): (String, String) =
                sqlx::query_as("SELECT username,role FROM users WHERE id=?")
                    .bind(id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(Error::missing)?;
            if role == "admin" && !enable {
                let admins: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM users WHERE role='admin' AND enabled=1 AND id<>?",
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                if admins == 0 {
                    return Err(Error::bad("不能删除或停用唯一的管理员"));
                }
            }
            let action = if delete {
                let count: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM devices WHERE owner_id=?")
                        .bind(id)
                        .fetch_one(&mut *tx)
                        .await?;
                if count > 0 {
                    return Err(Error::bad("该用户仍有设备，请先删除或转移设备"));
                }
                for statement in [
                    "DELETE FROM temp_tokens WHERE user_id=?",
                    "DELETE FROM assist_requests WHERE requester_id=?",
                    "DELETE FROM device_grants WHERE ? IN(owner_id,grantee_id)",
                    "DELETE FROM users WHERE id=?",
                ] {
                    sqlx::query(statement).bind(id).execute(&mut *tx).await?;
                }
                "user_delete"
            } else {
                sqlx::query("UPDATE users SET enabled=? WHERE id=?")
                    .bind(enable)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                if enable {
                    "user_enable"
                } else {
                    sqlx::query("UPDATE temp_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL")
                        .bind(now()).bind(id).execute(&mut *tx).await?;
                    sqlx::query("UPDATE device_grants SET ended_at=? WHERE ? IN(owner_id,grantee_id) AND ended_at IS NULL")
                        .bind(now()).bind(id).execute(&mut *tx).await?;
                    sqlx::query("UPDATE assist_requests SET state='cancelled' WHERE requester_id=? AND state='pending'")
                        .bind(id).execute(&mut *tx).await?;
                    "user_disable"
                }
            };
            tx.commit().await?;
            if !enable {
                app.sessions.lock().revoke(id);
                for dev in app
                    .connections
                    .read()
                    .values()
                    .filter(|dev| dev.owner == id)
                {
                    dev.disconnect(4001, "disabled");
                }
            }
            drop(_lock);
            app.audit.action(a, action, &name, 0, "", "ok").await?;
            ok(json!({"ok":true}))
        }
        _ => Err(Error::missing()),
    }
}
