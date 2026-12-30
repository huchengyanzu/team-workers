//! Mail-based account registration and password recovery. Keep the v0.9
//! code format. The one-time check and account change commit together.
use crate::{
    App,
    api::{Error, Reply, cookie, field, ok},
    auth,
    db::{iso, now},
};
use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rand::Rng;
use serde_json::{Value, json};
use sqlx::Row;
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::OnceCell;
use tw_protocol::{sha256, token};

#[derive(Default)]
pub struct Service {
    client: OnceCell<reqwest::Client>,
    limits: Mutex<HashMap<String, VecDeque<Instant>>>,
}
impl Service {
    fn allow_reset(&self, ip: &str, email: &str) -> bool {
        let mut hits = self.limits.lock();
        let now = Instant::now();
        let keys = [(format!("ip:{ip}"), 3), (format!("email:{email}"), 2)];
        if hits.len() > 4096 {
            hits.retain(|_, q| q.back().is_some_and(|t| t.elapsed().as_secs() < 60));
            if hits.len() > 4096 {
                return false;
            }
        }
        for (key, count) in &keys {
            let queue = hits.entry(key.clone()).or_default();
            while queue.front().is_some_and(|t| t.elapsed().as_secs() >= 60) {
                queue.pop_front();
            }
            if queue.len() >= *count {
                return false;
            }
        }
        for (key, _) in keys {
            hits.entry(key).or_default().push_back(now);
        }
        true
    }

    async fn deliver(&self, key: &str, email: &str, code: &str, reset: bool) -> bool {
        let Ok(client) = self
            .client
            .get_or_try_init(|| async {
                reqwest::Client::builder()
                    .https_only(true)
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(12))
                    .user_agent("team-workers-mailer/1.0")
                    .build()
            })
            .await
        else {
            return false;
        };
        let from = env(
            "TEAM_WORKERS_EMAIL_FROM",
            "team-workers <no-reply@notify.example.com>",
        );
        let reply = env("TEAM_WORKERS_EMAIL_REPLY_TO", "support@example.com");
        let action = if reset {
            "重置登录密码"
        } else {
            "注册"
        };
        let subject = format!("team-workers {action}验证码");
        let intro = format!("您正在为 team-workers 账号{action}，请使用以下验证码完成验证。");
        let note = "验证码 5 分钟内有效。若非本人操作，请忽略此邮件。";
        let msg = json!({"from":from,"to":[email],"subject":subject,"reply_to":reply,
            "text":format!("{intro}\n\n{code}\n\n{note}"),
            "html":format!("<div style=\"font-family:sans-serif;max-width:480px;margin:auto\"><h2>team-workers</h2><p>{intro}</p><p style=\"font-size:32px;letter-spacing:6px;font-weight:bold\">{code}</p><p>{note}</p></div>")});
        client
            .post("https://api.resend.com/emails")
            .bearer_auth(key)
            .json(&msg)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }
}
fn env(key: &str, fallback: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}
fn digest(email: &str, code: &str) -> String {
    sha256(format!("{email}|{code}"))
}
fn invalid() -> Error {
    Error::bad("验证码错误或已过期，请重新获取")
}
fn purpose(reset: bool) -> &'static str {
    if reset { "reset" } else { "register" }
}

async fn issue(
    app: &App,
    email: &str,
    reset: bool,
    configured: bool,
) -> Result<Option<String>, Error> {
    let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
    let now = Utc::now();
    let recent=sqlx::query("SELECT created_at,attempts FROM email_codes WHERE email=? AND purpose=? ORDER BY id DESC LIMIT 1")
        .bind(email).bind(purpose(reset)).fetch_optional(&mut *tx).await?;
    if let Some(row) = recent
        && (!reset || row.get::<i64, _>("attempts") < 5)
        && let Ok(created) = DateTime::parse_from_rfc3339(row.get("created_at"))
    {
        let age = now.signed_duration_since(created).num_seconds();
        if age < 60 {
            return Err(Error::new(
                if reset {
                    StatusCode::TOO_MANY_REQUESTS
                } else {
                    StatusCode::BAD_REQUEST
                },
                format!("发送太频繁，请 {} 秒后重试", 60 - age),
            ));
        }
    }
    let account: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM users WHERE email=? OR username=?")
            .bind(email)
            .bind(email)
            .fetch_optional(&mut *tx)
            .await?;
    let deliver = configured
        && if reset {
            account == Some(true)
        } else {
            account.is_none()
        };
    let code = format!("{:06}", rand::rng().random_range(0..1_000_000));
    // Invalidate every earlier code, including codes issued by the Python Hub.
    sqlx::query("UPDATE email_codes SET used=1 WHERE email=? AND purpose=? AND used=0")
        .bind(email)
        .bind(purpose(reset))
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO email_codes(email,code_hash,purpose,expires_at,attempts,used,created_at) VALUES(?,?,?,?,0,?,?)")
        .bind(email).bind(digest(email,&code)).bind(purpose(reset)).bind(iso(now+chrono::Duration::seconds(300))).bind(!deliver).bind(iso(now)).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(deliver.then_some(code))
}

async fn send(app: &App, email: &str, ip: &str, reset: bool) -> Reply {
    let accepted = if reset {
        json!({"ok":true,"message":"如果该邮箱已注册，验证码邮件已发出，请查收（5 分钟内有效）。"})
    } else {
        json!({"ok":true,"message":"验证码已发送到邮箱"})
    };
    if reset && !app.mail.allow_reset(ip, email) {
        app.audit
            .anonymous("password_reset_rate_limited", email, ip, "blocked")
            .await?;
        return ok(accepted);
    }
    let key = env("RESEND_API_KEY", "");
    let code = issue(app, email, reset, !key.is_empty()).await?;
    if key.is_empty() {
        let event = if reset {
            "password_reset_mail_unconfigured"
        } else {
            "register_mail_unconfigured"
        };
        app.audit.anonymous(event, email, ip, "fail").await?;
        if reset {
            return Err(Error::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "服务端邮件未配置，请联系管理员",
            ));
        }
    } else if let Some(code) = code {
        let sent = app.mail.deliver(&key, email, &code, reset).await;
        let event = if reset {
            "password_reset_code_sent"
        } else if sent {
            "register_code_sent"
        } else {
            "register_mail_fail"
        };
        app.audit
            .anonymous(event, email, ip, if sent { "ok" } else { "fail" })
            .await?;
        if !sent {
            sqlx::query(
                "UPDATE email_codes SET used=1 WHERE email=? AND purpose=? AND code_hash=?",
            )
            .bind(email)
            .bind(purpose(reset))
            .bind(digest(email, &code))
            .execute(&app.db)
            .await?;
            if reset {
                return Err(Error::new(
                    StatusCode::BAD_GATEWAY,
                    "验证码邮件发送失败，请稍后重试",
                ));
            }
        }
    } else if reset {
        let _ = auth::make_password(email.to_owned()).await;
        app.audit
            .anonymous("password_reset_code_sent", email, ip, "ok")
            .await?;
    }
    ok(accepted)
}

async fn consume(app: &App, email: &str, reset: bool, body: &Value) -> Result<(i64, Value), Error> {
    let pass = field(body, if reset { "new_password" } else { "password" });
    auth::check_password(pass)?;
    let code = field(body, "code").trim();
    if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) {
        return Err(invalid());
    }
    let row=sqlx::query("SELECT id,code_hash,expires_at,attempts FROM email_codes WHERE email=? AND purpose=? AND used=0 ORDER BY id DESC LIMIT 1")
        .bind(email).bind(purpose(reset)).fetch_optional(&app.db).await?.ok_or_else(invalid)?;
    if row.get::<i64, _>("attempts") >= 5
        || !DateTime::parse_from_rfc3339(row.get("expires_at")).is_ok_and(|t| t > Utc::now())
    {
        return Err(invalid());
    }
    let id: i64 = row.get("id");
    if !bool::from(
        digest(email, code)
            .as_bytes()
            .ct_eq(row.get::<&str, _>("code_hash").as_bytes()),
    ) {
        sqlx::query(
            "UPDATE email_codes SET attempts=attempts+1 WHERE id=? AND used=0 AND attempts<5",
        )
        .bind(id)
        .execute(&app.db)
        .await?;
        return Err(invalid());
    }
    // Run PBKDF2 off the event loop and outside the SQLite writer lock.
    let (salt, hash) = auth::make_password(pass.to_owned())
        .await
        .map_err(|_| Error::internal())?;
    let mut tx = app.db.begin_with("BEGIN IMMEDIATE").await?;
    let changed=sqlx::query("UPDATE email_codes SET used=1 WHERE id=? AND used=0 AND attempts<5 AND julianday(expires_at)>julianday('now')
            AND id=(SELECT max(id) FROM email_codes WHERE email=? AND purpose=?)")
        .bind(id).bind(email).bind(purpose(reset)).execute(&mut *tx).await?.rows_affected();
    if changed != 1 {
        return Err(invalid());
    }
    let (uid, result) = if reset {
        let uid = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM users WHERE (email=? OR username=?) AND enabled=1",
        )
        .bind(email)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(invalid)?;
        sqlx::query("UPDATE users SET salt=?,password_hash=? WHERE id=?")
            .bind(salt)
            .bind(hash)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        (
            uid,
            json!({"ok":true,"message":"密码已重置，请用新密码重新登录","hint":"如怀疑控制 token 泄露，请在管理台轮换"}),
        )
    } else {
        let key = token();
        let insert=sqlx::query("INSERT OR IGNORE INTO users(username,email,salt,password_hash,role,control_token,created_at) VALUES(?,?,?,?,'user',?,?)")
            .bind(email).bind(email).bind(salt).bind(hash).bind(&key).bind(now()).execute(&mut *tx).await?;
        if insert.rows_affected() != 1 {
            return Err(Error::bad("该邮箱已被注册"));
        }
        (
            insert.last_insert_rowid(),
            json!({"ok":true,"email":email,"control_token":key,"message":"注册成功，请保存你的控制 token（仅显示一次）"}),
        )
    };
    sqlx::query("UPDATE email_codes SET used=1 WHERE email=? AND purpose=? AND used=0")
        .bind(email)
        .bind(purpose(reset))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if reset {
        app.sessions.lock().revoke(uid);
    }
    Ok((uid, result))
}

pub async fn route(app: &App, h: &HeaderMap, ip: &str, path: &str, body: &Value) -> Reply {
    let reset = path.starts_with("/api/forgot/");
    let issue = path.ends_with("/send-code");
    if reset
        && issue
        && !app
            .sessions
            .lock()
            .verify(cookie(h, "captcha_id"), field(body, "captcha"))
    {
        return Err(Error::bad("图形验证码不正确，请重新输入"));
    }
    let email = field(body, "email").trim().to_lowercase();
    if !auth::valid_email(&email) {
        return Err(Error::bad("邮箱格式不正确"));
    }
    if issue {
        return send(app, &email, ip, reset).await;
    }
    match consume(app, &email, reset, body).await {
        Ok((uid, body)) => {
            let actor = auth::Actor {
                id: uid,
                name: email,
                role: String::new(),
                ip: ip.into(),
                via: "email",
                scope: None,
            };
            app.audit
                .action(
                    &actor,
                    if reset {
                        "password_reset_ok"
                    } else {
                        "register_ok"
                    },
                    "",
                    0,
                    "",
                    "ok",
                )
                .await?;
            ok(body)
        }
        Err(e) => {
            app.audit
                .anonymous(
                    if reset {
                        "password_reset_fail"
                    } else {
                        "register_fail"
                    },
                    &email,
                    ip,
                    "fail",
                )
                .await?;
            Err(e)
        }
    }
}
