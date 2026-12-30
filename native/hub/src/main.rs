//! team-workers Hub. Two listeners match the existing reverse proxy configuration.
mod api;
mod assist;
mod audit;
mod auth;
mod db;
mod devices;
mod mail;
mod plans;
mod session;
mod transfers;
mod users;
mod work;
mod ws;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use axum::{Router, extract::DefaultBodyLimit, routing::get};
use clap::Parser;
use parking_lot::{Mutex, RwLock};
use sqlx::SqlitePool;
use tokio::{net::TcpListener, sync::Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(version, about = "team-workers Hub (Rust)")]
struct Args {
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 8765)]
    ws_port: u16,
    #[arg(long, default_value_t = 8766)]
    http_port: u16,
    #[arg(long, default_value = "./hub.db")]
    db: PathBuf,
    #[arg(long, default_value = "admin")]
    admin_user: String,
    #[arg(long, env = "ADMIN_EMAIL", hide_env_values = true)]
    admin_email: Option<String>,
    #[arg(long, env = "ADMIN_PASSWORD", hide_env_values = true)]
    admin_pass: Option<String>,
    #[arg(long, env = "CONTROL_TOKEN", hide_env_values = true)]
    control_token: Option<String>,
    #[arg(long)]
    reset_admin_pass: Option<String>,
    #[arg(long)]
    cookie_secure: bool,
    #[arg(long,default_values=["127.0.0.1","::1"])]
    trusted_proxy: Vec<IpAddr>,
    #[arg(long, default_value = "prototype/ws_remote/ui/downloads")]
    downloads: PathBuf,
}

type App = Arc<Hub>;

struct Hub {
    db: SqlitePool,
    connections: RwLock<HashMap<String, Arc<ws::Device>>>,
    // Serialize credential replacement and connection registration. Never hold
    // this across a network await or an HTTP task wait.
    registration: AsyncMutex<()>,
    sessions: Mutex<session::Sessions>,
    audit: audit::Audit,
    transfers: transfers::Service,
    plans: plans::Service,
    work: work::Service,
    mail: mail::Service,
    secure: bool,
    proxies: Vec<IpAddr>,
    downloads: PathBuf,
    shutdown: CancellationToken,
}

async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM");
        tokio::select! { _=term.recv()=>{}, _=tokio::signal::ctrl_c()=>{} }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let _lease = db::lease(&args.db)?;
    if args.reset_admin_pass.is_some() {
        let db = db::connect(&args.db).await?;
        db::initialize(&db, &args).await?;
        db.close().await;
        println!("admin password reset OK");
        return Ok(());
    }
    let ws = TcpListener::bind((args.host.as_str(), args.ws_port))
        .await
        .context("WS listen")?;
    let http = TcpListener::bind((args.host.as_str(), args.http_port))
        .await
        .context("HTTP listen")?;
    let db = db::connect(&args.db).await?;
    db::initialize(&db, &args).await?;
    let app = Arc::new(Hub {
        audit: audit::Audit::new(db.clone()),
        transfers: Default::default(),
        plans: Default::default(),
        work: Default::default(),
        mail: Default::default(),
        db,
        connections: Default::default(),
        registration: Default::default(),
        sessions: Default::default(),
        secure: args.cookie_secure,
        proxies: args.trusted_proxy,
        downloads: args.downloads,
        shutdown: CancellationToken::new(),
    });
    let scheduler = transfers::start(&app).await?;
    let workflows = work::start(&app);
    let api = Router::new()
        .fallback(api::route)
        .layer(DefaultBodyLimit::max(tw_protocol::MAX_BODY))
        .route(
            "/api/transfer",
            axum::routing::post(api::route).layer(DefaultBodyLimit::max(768 * 1024)),
        )
        .with_state(app.clone());
    let devices = Router::new()
        .route("/", get(ws::upgrade))
        .route("/ws", get(ws::upgrade))
        .with_state(app.clone());
    println!("WS   ws://{}/ws", ws.local_addr()?);
    println!("WEB  http://{}/login.html", http.local_addr()?);
    let stop = app.shutdown.clone();
    tokio::spawn(async move {
        signal().await;
        stop.cancel();
    });
    let ws_server =
        axum::serve(ws, devices).with_graceful_shutdown(app.shutdown.clone().cancelled_owned());
    let http_server = axum::serve(
        http,
        api.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(app.shutdown.clone().cancelled_owned());
    tokio::try_join!(ws_server, http_server)?;
    // Hyper upgrades run independently from the HTTP server.
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while !app.connections.read().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let _ = scheduler.await;
    let _ = workflows.await;
    app.db.close().await;
    Ok(())
}
