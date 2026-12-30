//! Loopback-only device settings. A local web page must still pass the OS user
//! and Host checks. Never send the actual pairing key to the browser.
use crate::{App, files::expand, info::Sampler};
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, OriginalUri, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
#[cfg(target_os = "macos")]
use std::time::Duration;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{net::TcpListener, task::JoinHandle};

#[cfg(target_os = "macos")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginPreference {
    enabled: bool,
    #[serde(default, rename = "target")]
    _target: LoginTarget,
}
#[cfg(target_os = "macos")]
#[derive(Default, serde::Deserialize)]
enum LoginTarget {
    #[default]
    #[serde(rename = "device")]
    Device,
}

struct Web {
    dev: App,
    port: u16,
    write: tokio::sync::Mutex<()>,
}

#[cfg(target_os = "macos")]
async fn owner(local: u16, peer: u16) -> bool {
    let uid = nix::unistd::geteuid().as_raw();
    let exe = "/usr/sbin/lsof";
    let mut cmd = tokio::process::Command::new(exe);
    cmd.args([
        "-nP",
        // Query sockets without waiting on an unrelated network volume.
        "-b",
        "-w",
        "-a",
        "-u",
        &uid.to_string(),
        &format!("-iTCP:{local}"),
        "-sTCP:ESTABLISHED",
        "-F",
        "un",
    ])
    .kill_on_drop(true);
    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await else {
        return false;
    };
    let endpoint = format!("n127.0.0.1:{peer}->127.0.0.1:{local}");
    let mut same = false;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.starts_with('p') {
            same = false;
        }
        if line.starts_with('u') {
            same = line == format!("u{uid}");
        }
        if same && line == endpoint {
            return out.status.success();
        }
    }
    false
}

#[cfg(target_os = "linux")]
async fn owner(local: u16, peer: u16) -> bool {
    for (table, address) in [
        ("tcp", "0100007F"),
        ("tcp6", "0000000000000000FFFF00000100007F"),
    ] {
        let Ok(rows) = tokio::fs::read_to_string(format!("/proc/self/net/{table}")).await else {
            continue;
        };
        let client = format!("{address}:{peer:04X}");
        let server = format!("{address}:{local:04X}");
        for row in rows.lines() {
            let parts: Vec<_> = row.split_whitespace().collect();
            if parts.len() > 7 && parts[1] == client && parts[2] == server && parts[3] == "01" {
                return parts[7].parse::<u32>().ok() == Some(nix::unistd::geteuid().as_raw());
            }
        }
    }
    false
}

#[cfg(windows)]
async fn owner(local: u16, peer: u16) -> bool {
    tokio::task::spawn_blocking(move || crate::windows::same_user(local, peer).unwrap_or(false))
        .await
        .unwrap_or(false)
}
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
async fn owner(_: u16, _: u16) -> bool {
    false
}

fn browse(path: String) -> Result<Value> {
    if path.is_empty() {
        let mut dirs = Vec::new();
        if let Some(home) = std::env::home_dir() {
            dirs.push(json!({"name":"用户主目录 ~","path":home}));
        }
        if cfg!(unix) {
            dirs.push(json!({"name":"根目录 /","path":"/"}));
        }
        return Ok(json!({"ok":true,"path":"","parent":null,"roots":true,"dirs":dirs}));
    }
    let root = expand(&PathBuf::from(path))?.canonicalize()?;
    let mut dirs = Vec::new();
    for item in std::fs::read_dir(&root)?.flatten() {
        if dirs.len() >= 500 {
            break;
        }
        if item.file_type().is_ok_and(|t| t.is_dir()) {
            dirs.push(json!({"name":item.file_name().to_string_lossy(),"path":item.path()}));
        }
    }
    dirs.sort_by_cached_key(|v| v["name"].to_string().to_lowercase());
    Ok(json!({"ok":true,"path":root,"parent":root.parent(),"roots":false,"dirs":dirs}))
}

fn reply(code: StatusCode, data: Value) -> Response {
    (code, [(header::CACHE_CONTROL, "no-store")], Json(data)).into_response()
}

async fn route(
    State(w): State<Arc<Web>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let app = &w.dev;
    let h = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    };
    let host = h("host");
    if !peer.ip().is_loopback()
        || !(host == format!("127.0.0.1:{}", w.port) || host == format!("localhost:{}", w.port))
    {
        return reply(StatusCode::FORBIDDEN, json!({"error":"invalid local host"}));
    }
    let path = uri.path();
    if method == Method::GET {
        let asset = match path {
            "/" | "/device.html" => Some((
                "text/html; charset=utf-8",
                include_str!("../../../prototype/ws_remote/ui/device.html"),
            )),
            "/theme.css" => Some((
                "text/css; charset=utf-8",
                include_str!("../../../prototype/ws_remote/ui/theme.css"),
            )),
            _ => None,
        };
        if let Some((mime, asset)) = asset {
            return (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, "no-store"),
                    (header::X_FRAME_OPTIONS, "DENY"),
                ],
                asset,
            )
                .into_response();
        }
    }
    if !path.starts_with("/api/local/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if method != Method::GET
        && (h("x-local-config") != "1"
            || headers.contains_key("origin") && h("origin") != format!("http://{host}"))
    {
        return reply(StatusCode::FORBIDDEN, json!({"error":"CSRF check failed"}));
    }
    if !owner(w.port, peer.port()).await {
        return reply(
            StatusCode::FORBIDDEN,
            json!({"error":"仅设备服务的系统属主可访问本机配置"}),
        );
    }
    let result = match (method.as_str(), path) {
        ("GET" | "POST", "/api/local/lan") => {
            let _save = w.write.lock().await;
            let change = || -> Result<Value> {
                let cfg = app.config.borrow().clone();
                let mut action = None;
                if method == Method::POST {
                    let data: Value = serde_json::from_slice(&body)?;
                    if data["action"] == "mode" {
                        let mode = data["mode"].as_str().context("缺少模式")?;
                        anyhow::ensure!(mode != "auto" || cfg.configured(), "自动模式需先配置 Hub");
                        let mut next = cfg.as_ref().clone();
                        if mode == "lan" && !next.configured() {
                            if next.device_id.is_empty() {
                                next.device_id = tw_protocol::new_id("lan");
                            }
                            next.allowlist.get_or_insert_with(Vec::new);
                        }
                        next.extra.insert("lan_mode".into(), json!(mode));
                        next.validate()?;
                        next.files()?;
                        next.save(&app.path)?;
                        app.lan.write().take();
                        app.config.send_replace(Arc::new(next));
                        return Ok(json!({"ok":true,"mode":mode}));
                    }
                    action = Some(data);
                }
                let service = app.lan.read();
                if let Some(service) = service.as_ref() {
                    let mut v = service.local(action.as_ref())?;
                    v["ready"] = json!(true);
                    v["mode"] = json!(cfg.lan_mode());
                    Ok(v)
                } else {
                    anyhow::ensure!(action.is_none(), "局域网服务尚未启动");
                    Ok(json!({"mode":cfg.lan_mode(),"ready":false,"error":&*app.lan_error.read()}))
                }
            };
            match change() {
                Ok(v) => v,
                Err(e) => return reply(StatusCode::BAD_REQUEST, json!({"error":e.to_string()})),
            }
        }
        ("GET", "/api/local/config") => app.config.borrow().public(),
        ("GET", "/api/local/status") => {
            let (state, error, changed) = *app.status.read();
            let cfg = app.config.borrow();
            json!({"state":state,"status":state,"error":error,"last_error":error,"last_change":changed,"connected_at":changed,
                "server_url":cfg.server_url,"device_id":cfg.device_id})
        }
        ("GET", "/api/local/info") => Sampler::collect(&app.sampler).await,
        ("GET", "/api/local/browse") => {
            let path = url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
                .find(|(k, _)| k == "path")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            tokio::task::spawn_blocking(move || browse(path))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_else(|| json!({"ok":false,"dirs":[],"error":"无法读取目录"}))
        }
        #[cfg(target_os = "macos")]
        ("GET" | "POST", "/api/local/autostart") => {
            let change = if method == Method::POST {
                let Ok(input) = serde_json::from_slice::<LoginPreference>(&body) else {
                    return reply(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"无效的设备登录启动设置"}),
                    );
                };
                Some(input.enabled)
            } else {
                None
            };
            let _save = w.write.lock().await;
            match crate::login::preference(&app.path, change).await {
                Ok(data) => data,
                Err(e) => {
                    return reply(
                        StatusCode::CONFLICT,
                        json!({"ok":false,"error":e.to_string()}),
                    );
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        ("GET", "/api/local/autostart") => {
            json!({"enabled":false,"supported":false,"platform":std::env::consts::OS,"hint":"当前平台请使用系统设置管理登录自启。"})
        }
        ("POST", "/api/local/config") => {
            let _save = w.write.lock().await;
            let Ok(data) = serde_json::from_slice::<Value>(&body) else {
                return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid JSON"}));
            };
            if !data.is_object() {
                return reply(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"invalid configuration"}),
                );
            }
            let cfg = app.config.borrow().clone();
            let path = app.path.clone();
            let saved = tokio::task::spawn_blocking(move || {
                let next = cfg.updated(&data)?;
                next.files()?;
                next.save(&path)?;
                Ok::<_, anyhow::Error>(next)
            })
            .await;
            match saved {
                Ok(Ok(next)) => {
                    let public = next.public();
                    app.lan.write().take();
                    app.config.send_replace(Arc::new(next));
                    json!({"ok":true,"config":public})
                }
                _ => {
                    return reply(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"配置保存失败，请检查服务器地址、允许目录和配置权限"}),
                    );
                }
            }
        }
        ("POST", "/api/local/exit") => {
            app.stop.cancel();
            json!({"ok":true})
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    reply(StatusCode::OK, result)
}

pub async fn start(app: &App, port: u16, browser: bool) -> Result<JoinHandle<()>> {
    let mut listener = None;
    let ports = if port == 0 {
        18770..=18779
    } else {
        port..=port
    };
    for port in ports {
        if let Ok(bind) = TcpListener::bind(("127.0.0.1", port)).await {
            listener = Some(bind);
            break;
        }
    }
    let listener = listener.context("无法绑定本机配置端口")?;
    let port = listener.local_addr()?.port();
    let web = Arc::new(Web {
        dev: app.clone(),
        port,
        write: Default::default(),
    });
    let router = Router::new()
        .fallback(route)
        .layer(DefaultBodyLimit::max(128 * 1024))
        .with_state(web);
    let url = format!("http://127.0.0.1:{port}/");
    println!("[device] 本地配置页 {url}");
    if browser {
        #[cfg(windows)]
        tokio::task::spawn_blocking(move || crate::windows::open_url(&url));
        #[cfg(not(windows))]
        {
            let opener = if cfg!(target_os = "macos") {
                "/usr/bin/open"
            } else {
                "/usr/bin/xdg-open"
            };
            tokio::spawn(async move {
                let _ = tokio::process::Command::new(opener).arg(url).status().await;
            });
        }
    }
    let stop = app.stop.clone();
    Ok(tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(stop.cancelled_owned())
        .await;
    }))
}
