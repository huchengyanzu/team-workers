use crate::{
    App,
    api::{Error, Reply, cookie, field, ok, with_cookie},
    auth::{Actor, verify_password},
};
use axum::{
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
};
use rand::Rng;
use serde_json::{Value, json};
use sqlx::Row;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tw_protocol::token;

const IDLE: Duration = Duration::from_secs(1800);
const TTL: Duration = Duration::from_secs(8 * 3600);
const CAPTCHA_TTL: Duration = Duration::from_secs(180);

struct Session {
    uid: i64,
    ip: String,
    created: Instant,
    last: Instant,
}
#[derive(Default)]
pub struct Sessions {
    sessions: HashMap<String, Session>,
    captchas: HashMap<String, (String, Instant)>,
    fails: HashMap<(String, String), (u32, Instant)>,
    denied: HashMap<String, Instant>,
}

impl Sessions {
    pub fn note_denied(&mut self, ip: &str) -> bool {
        if self
            .denied
            .get(ip)
            .is_some_and(|t| t.elapsed().as_secs() < 1)
        {
            return false;
        }
        if self.denied.len() >= 1024 {
            self.denied.retain(|_, t| t.elapsed().as_secs() < 1);
        }
        if self.denied.len() >= 1024 {
            return false;
        }
        self.denied.insert(ip.to_owned(), Instant::now());
        true
    }
    fn create(&mut self, uid: i64, ip: &str) -> String {
        self.sessions
            .retain(|_, s| s.created.elapsed() < TTL && s.last.elapsed() < IDLE);
        let sid = token();
        let time = Instant::now();
        self.sessions.insert(
            sid.clone(),
            Session {
                uid,
                ip: ip.to_owned(),
                created: time,
                last: time,
            },
        );
        sid
    }
    pub fn lookup(&mut self, sid: &str) -> Option<(i64, String)> {
        let s = self.sessions.get_mut(sid)?;
        if s.created.elapsed() >= TTL || s.last.elapsed() >= IDLE {
            self.destroy(sid);
            return None;
        }
        s.last = Instant::now();
        Some((s.uid, s.ip.clone()))
    }
    pub fn destroy(&mut self, sid: &str) {
        self.sessions.remove(sid);
    }
    pub fn revoke(&mut self, uid: i64) {
        self.sessions.retain(|_, s| s.uid != uid);
    }
    fn issue(&mut self) -> (String, String) {
        self.captchas.retain(|_, (_, t)| t.elapsed() < CAPTCHA_TTL);
        if self.captchas.len() >= 1000
            && let Some(id) = self
                .captchas
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(id, _)| id.clone())
        {
            self.captchas.remove(&id);
        }
        let id = token();
        let mut rng = rand::rng();
        let alphabet = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let code: String = (0..5)
            .map(|_| alphabet[rng.random_range(0..alphabet.len())] as char)
            .collect();
        let mut svg = String::from(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="150" height="46" viewBox="0 0 150 46"><rect width="150" height="46" fill="#eef2f7"/>"##,
        );
        for _ in 0..5 {
            let (x, y) = (rng.random_range(0..46), rng.random_range(0..46));
            svg.push_str(&format!(
                r##"<path d="M0 {x} L150 {y}" stroke="#bcc9da"/>"##
            ));
        }
        for (i, ch) in code.chars().enumerate() {
            let (x, y, d) = (
                14 + i * 27,
                rng.random_range(29..38),
                rng.random_range(-16..17),
            );
            svg.push_str(&format!(r##"<text x="{x}" y="{y}" font-size="25" font-family="monospace" font-weight="700" fill="#1f3a5f" transform="rotate({d} {x} {y})">{ch}</text>"##));
        }
        svg.push_str("</svg>");
        self.captchas.insert(id.clone(), (code, Instant::now()));
        (id, svg)
    }
    pub fn verify(&mut self, id: &str, code: &str) -> bool {
        self.captchas.remove(id).is_some_and(|(expected, t)| {
            t.elapsed() < CAPTCHA_TTL
                && bool::from(
                    expected
                        .as_bytes()
                        .ct_eq(code.trim().to_ascii_uppercase().as_bytes()),
                )
        })
    }
    fn locked(&self, ip: &str, account: &str) -> u64 {
        ["", account]
            .into_iter()
            .filter_map(|name| self.fails.get(&(ip.to_owned(), name.to_owned())))
            .map(|(_, until)| {
                until
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .div_ceil(1000) as u64
            })
            .max()
            .unwrap_or_default()
    }
    fn failure(&mut self, ip: &str, account: &str) -> (u32, u64) {
        let mut left = 5;
        if self.fails.len() >= 8192 {
            self.fails
                .retain(|_, (_, t)| t.elapsed() < Duration::from_secs(86400));
        }
        for name in ["", account] {
            if name.is_empty() && account.is_empty() && left != 5 {
                break;
            }
            let state = self
                .fails
                .entry((ip.to_owned(), name.to_owned()))
                .or_insert((0, Instant::now()));
            state.0 = state.0.saturating_add(1);
            if state.0 >= 5 {
                let lock = (900u64 << ((state.0 - 5).min(7))).min(86400);
                state.1 = Instant::now() + Duration::from_secs(lock);
            }
            left = left.min(5u32.saturating_sub(state.0));
        }
        (left, self.locked(ip, account))
    }
}

pub fn captcha(app: &App) -> Reply {
    let (id, svg) = app.sessions.lock().issue();
    let response = (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        svg,
    )
        .into_response();
    with_cookie(response, "captcha_id", &id, app.secure, Some(180))
}

pub async fn login(app: &App, headers: &HeaderMap, ip: &str, body: &Value) -> Reply {
    let email = body
        .get("email")
        .or_else(|| body.get("username"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_lowercase()
        .chars()
        .take(254)
        .collect::<String>();
    let locked = {
        let mut sessions = app.sessions.lock();
        if !sessions.verify(cookie(headers, "captcha_id"), field(body, "captcha")) {
            return Err(Error::bad("验证码错误或已过期"));
        }
        sessions.locked(ip, &email)
    };
    if locked > 0 {
        app.audit
            .anonymous("login_blocked", &email, ip, "blocked")
            .await?;
        return Err(Error(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"ok":false,"locked":true,"locked_until":locked,"error":"请稍后再试"}),
        ));
    }
    let row=sqlx::query("SELECT id,username,role,salt,password_hash FROM users WHERE (username=? OR email=?) AND enabled=1 AND ?<>''")
        .bind(&email).bind(&email).bind(&email).fetch_optional(&app.db).await?;
    let (salt, hash) = row
        .as_ref()
        .map(|r| {
            (
                r.get::<String, _>("salt"),
                r.get::<String, _>("password_hash"),
            )
        })
        .unwrap_or_else(|| ("0".repeat(32), "0".repeat(64)));
    let verified = verify_password(field(body, "password").to_owned(), salt, hash.clone()).await;
    let Some(row) = row.filter(|_| verified) else {
        let (left, lock) = app.sessions.lock().failure(ip, &email);
        app.audit
            .anonymous("login_fail", &email, ip, "fail")
            .await?;
        return Err(Error(
            StatusCode::UNAUTHORIZED,
            json!({"ok":false,"error":"账号或密码错误","attempts_left":left,"locked_until":(lock>0).then_some(lock)}),
        ));
    };
    let actor = Actor {
        id: row.get("id"),
        name: row.get("username"),
        role: row.get("role"),
        ip: ip.to_string(),
        via: "session",
        scope: None,
    };
    let sid = {
        let mut sessions = app.sessions.lock();
        sessions.fails.remove(&(ip.to_owned(), email.clone()));
        sessions.fails.remove(&(ip.to_owned(), String::new()));
        sessions.create(actor.id, ip)
    };
    // The account may have been disabled or reset during PBKDF2.
    let valid: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM users WHERE id=? AND password_hash=? AND enabled=1",
    )
    .bind(actor.id)
    .bind(hash)
    .fetch_one(&app.db)
    .await?;
    if valid != 1 {
        app.sessions.lock().destroy(&sid);
        return Err(Error::denied("登录已失效"));
    }
    app.audit
        .action(&actor, "login_success", "", 0, "", "ok")
        .await?;
    with_cookie(
        ok(json!({"ok":true,"email":email,"username":actor.name,"role":actor.role}))?,
        "session",
        &sid,
        app.secure,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn single_use_and_backoff() {
        let mut s = Sessions::default();
        let (id, _) = s.issue();
        let code = s.captchas[&id].0.clone();
        assert!(!s.verify(&id, "wrong"));
        assert!(!s.verify(&id, &code));
        for _ in 0..5 {
            s.failure("localhost", "test");
        }
        assert!(s.locked("localhost", "test") > 0);
        assert!(s.locked("localhost", "other") > 0);
        assert_eq!(s.locked("elsewhere", "test"), 0);
    }
}
