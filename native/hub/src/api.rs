use crate::{App, assist, auth, devices, session, users};
use axum::{
    Json,
    body::{Body, Bytes},
    extract::{ConnectInfo, OriginalUri, State, rejection::BytesRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
};
use tokio_util::io::ReaderStream;

pub type Reply = Result<Response, Error>;
pub type Query = HashMap<String, String>;

#[derive(Debug)]
pub struct Error(pub StatusCode, pub Value);

impl Error {
    pub fn new(status: StatusCode, message: impl AsRef<str>) -> Self {
        Self(status, json!({"ok":false,"error":message.as_ref()}))
    }
    pub fn bad(message: impl AsRef<str>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
    pub fn denied(message: impl AsRef<str>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }
    pub fn missing() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not found")
    }
    pub fn offline() -> Self {
        Self(
            StatusCode::CONFLICT,
            json!({"error_code":"device_offline","error":"device offline"}),
        )
    }
    pub fn busy() -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "too many pending requests")
    }
    pub fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        eprintln!("Hub storage error: {e}");
        Self::internal()
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, [(header::CACHE_CONTROL, "no-store")], Json(self.1)).into_response()
    }
}
pub fn ok(data: Value) -> Reply {
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(data)).into_response())
}
pub fn field<'a>(data: &'a Value, key: &str) -> &'a str {
    data.get(key).and_then(Value::as_str).unwrap_or_default()
}
pub fn header_str<'a>(headers: &'a HeaderMap, key: &str) -> &'a str {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}
pub fn cookie<'a>(headers: &'a HeaderMap, key: &str) -> &'a str {
    header_str(headers, "cookie")
        .split(';')
        .filter_map(|s| s.trim().split_once('='))
        .find_map(|(k, v)| (key == k).then_some(v))
        .unwrap_or_default()
}
pub fn with_cookie(
    mut response: Response,
    key: &str,
    value: &str,
    secure: bool,
    age: Option<u32>,
) -> Reply {
    let mut cookie = format!("{key}={value}; Path=/; HttpOnly; SameSite=Strict");
    if secure {
        cookie.push_str("; Secure");
    }
    if let Some(age) = age {
        cookie.push_str(&format!("; Max-Age={age}"));
    }
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| Error::internal())?,
    );
    Ok(response)
}

fn asset(path: &str) -> Reply {
    macro_rules! file {
        ($name:literal) => {
            &include_bytes!(concat!("../../../prototype/ws_remote/ui/", $name))[..]
        };
    }
    let (mime, bytes) = match path {
        "/" | "/login.html" => ("text/html; charset=utf-8", file!("login.html")),
        "/admin.html" => ("text/html; charset=utf-8", file!("admin.html")),
        "/assist.html" => ("text/html; charset=utf-8", file!("assist.html")),
        "/work.html" => ("text/html; charset=utf-8", file!("work.html")),
        "/theme.css" => ("text/css; charset=utf-8", file!("theme.css")),
        "/favicon.png" | "/favicon.ico" => ("image/png", file!("favicon.png")),
        _ => return Err(Error::missing()),
    };
    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

// The embedded catalog is the entire public allowlist. Legacy URLs point at
// the new binary, never at a fallback file from an old download directory.
static CATALOG: std::sync::LazyLock<Vec<Value>> = std::sync::LazyLock::new(|| {
    serde_json::from_str(include_str!("downloads.json")).expect("invalid release catalog")
});

async fn packages(app: &App) -> Vec<Value> {
    let mut files = Vec::new();
    for item in CATALOG.iter() {
        let Some(file) = item["file"].as_str() else {
            continue;
        };
        if let Ok(meta) = tokio::fs::symlink_metadata(app.downloads.join(file)).await
            && meta.is_file()
            && meta.len() > 0
        {
            let mut entry = item.clone();
            entry["bytes"] = json!(meta.len());
            entry["checksum"] = json!(
                tokio::fs::symlink_metadata(app.downloads.join(format!("{file}.sha256")))
                    .await
                    .is_ok_and(|m| m.is_file() && m.len() > 0)
            );
            files.push(entry);
        }
    }
    files
}

async fn download(app: &App, requested: &str, head: bool) -> Reply {
    let checksum = requested.strip_suffix(".sha256");
    let base = checksum.unwrap_or(requested);
    let file = CATALOG
        .iter()
        .find(|item| item["file"] == base || item["alias"] == base)
        .and_then(|item| item["file"].as_str())
        .ok_or_else(Error::missing)?;
    let name = if checksum.is_some() {
        format!("{file}.sha256")
    } else {
        file.to_owned()
    };
    let mime = if checksum.is_some() {
        "text/plain; charset=utf-8"
    } else if file.ends_with(".zip") {
        "application/zip"
    } else if file.ends_with(".tar.gz") {
        "application/gzip"
    } else {
        "application/octet-stream"
    };
    let path = app.downloads.join(&name);
    if !tokio::fs::symlink_metadata(&path)
        .await
        .is_ok_and(|m| m.is_file())
    {
        return Err(Error::missing());
    }
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| Error::missing())?;
    let size = file.metadata().await.map_err(|_| Error::internal())?.len();
    let body = if head {
        Body::empty()
    } else {
        Body::from_stream(ReaderStream::with_capacity(file, 128 * 1024))
    };
    Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, size)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )
        .header(header::CACHE_CONTROL, "public, no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body)
        .map_err(|_| Error::internal())
}

fn client_ip(app: &App, peer: IpAddr, headers: &HeaderMap) -> String {
    if app.proxies.contains(&peer)
        && let Ok(addr) = header_str(headers, "x-real-ip").parse::<IpAddr>()
    {
        return addr.to_string();
    }
    peer.to_string()
}

pub async fn route(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    let ip = client_ip(&app, peer.ip(), &headers);
    let method = method.as_str();
    let path = uri.path();
    let query: Query = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .into_owned()
        .collect();
    let body = body.map_err(|e| Error::new(e.status(), "invalid or oversized request body"))?;
    let data: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).map_err(|_| Error::bad("invalid JSON"))?
    };
    if !data.is_object() {
        return Err(Error::bad("expected a JSON object"));
    }
    match (method, path) {
        (
            "GET",
            "/" | "/login.html" | "/assist.html" | "/theme.css" | "/favicon.png" | "/favicon.ico",
        ) => return asset(path),
        ("GET" | "HEAD", p) if p.starts_with("/downloads/") => {
            return download(&app, &p[11..], method == "HEAD").await;
        }
        ("GET", "/api/captcha.svg") => return session::captcha(&app),
        (
            "POST",
            "/api/register/send-code"
            | "/api/register/verify"
            | "/api/forgot/send-code"
            | "/api/forgot/reset",
        ) => return crate::mail::route(&app, &headers, &ip, path, &data).await,
        ("POST", "/api/login") => return session::login(&app, &headers, &ip, &data).await,
        _ => {}
    }
    let Some(actor) = auth::authenticate(&app, &headers, &ip).await? else {
        if path.ends_with(".html") {
            return Ok((StatusCode::FOUND, [(header::LOCATION, "/login.html")]).into_response());
        }
        return Err(Error::new(StatusCode::UNAUTHORIZED, "未登录或凭证无效"));
    };
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    let parts = parts.as_slice();
    actor.authorize(method, parts)?;
    if actor.session()
        && method == "POST"
        && matches!(parts, ["api", "work" | "transfers", ..])
        && header_str(&headers, "x-work-request") != "1"
    {
        return Err(Error::denied("missing work request header"));
    }
    match (method, parts) {
        ("GET", ["admin.html" | "work.html"]) => asset(path),
        ("GET", ["api", "session"]) => {
            let mut session = actor.summary();
            if actor.session() {
                session["rust_packages"] = json!(packages(&app).await);
            }
            ok(session)
        }
        ("POST", ["api", "logout"]) if actor.session() => {
            app.sessions.lock().destroy(cookie(&headers, "session"));
            app.audit.action(&actor, "logout", "", 0, "", "ok").await?;
            with_cookie(ok(json!({"ok":true}))?, "session", "", app.secure, Some(0))
        }
        ("POST", ["api", "change-password"]) => users::change_password(&app, &actor, &data).await,
        (_, ["api", "admin", "users", tail @ ..]) => {
            users::manage(&app, &actor, method, tail, &data).await
        }
        (_, ["api", "temp-tokens", tail @ ..]) => {
            auth::manage(&app, &actor, method, tail, &data).await
        }
        (_, ["api", "assist", tail @ ..]) => {
            assist::manage(&app, &actor, method, tail, &data).await
        }
        (_, ["api", "work", tail @ ..]) => {
            crate::work::route(&app, &actor, method, tail, &data, &query).await
        }
        (_, ["api", "plans", tail @ ..]) => {
            crate::plans::route(&app, &actor, method, tail, &data).await
        }
        (_, ["api", "transfers", tail @ ..]) => {
            crate::transfers::route(&app, &actor, method, tail, &data).await
        }
        ("GET", ["api", "downloads"]) => ok(json!({"packages":packages(&app).await})),
        ("GET", ["api", "devices"]) => devices::list(&app, &actor).await,
        ("GET", ["api", "overview"]) => devices::overview(&app, &actor).await,
        (_, ["api", "admin", "devices", tail @ ..]) => {
            devices::manage(&app, &actor, method, tail, &data).await
        }
        ("POST", ["api", op @ ("tasks" | "transfer" | "windesk")]) => {
            devices::dispatch(&app, &actor, op, &data).await
        }
        ("GET", ["api", "tasks", id]) => devices::get_task(&app, &actor, id).await,
        ("GET", ["api", "logs"]) => ok(app.audit.query(&actor, &query, 20).await?),
        ("GET", ["api", "log-actions"]) => ok(json!({"actions":app.audit.actions(&actor).await?})),
        _ => Err(Error::missing()),
    }
}
