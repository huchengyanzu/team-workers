//! Small controller for the public HTTP API. No implicit shell or command retry.
mod copy;
mod lan;
mod transfer;
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use reqwest::{Client, header::HeaderValue, redirect::Policy};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, path::PathBuf, time::Duration};
use tw_protocol::MAX_FRAME;
use url::{Host, Url};

#[derive(Parser)]
#[command(version, about = "team-workers control client (Rust)")]
struct Args {
    /// Prefer a paired local device, require direct access, or use only the Hub.
    #[arg(long, value_enum, env = "TW_MODE")]
    mode: Option<lan::Mode>,
    #[arg(long, env = "REMOTE_SERVER", hide_env_values = true)]
    base: Option<String>,
    #[arg(long, env = "REMOTE_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// Existing Agent Skill configuration with server and token fields.
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Discover and pair with a device on this network.
    Lan {
        #[command(subcommand)]
        action: lan::Command,
    },
    #[command(alias = "devices")]
    List,
    Create {
        #[arg(default_value = "未命名")]
        name: String,
        #[arg(default_value = "")]
        platform: String,
    },
    /// Run an approved command and return its receipt.
    Exec(Execution),
    /// Start an approved command in the background.
    Start(Execution),
    /// Read a background job's status and output.
    Job {
        device_id: String,
        job_id: String,
    },
    /// Stop a background job on its device.
    Cancel {
        device_id: String,
        job_id: String,
    },
    FileList {
        device_id: String,
        path: String,
    },
    /// Account-scoped activity and task counts.
    Overview,
    /// Recent audit records visible to the current account.
    Logs,
    /// Inspect or submit workflow requests using the Hub JSON format.
    Work {
        #[command(subcommand)]
        action: Work,
    },
    /// Preview or inspect an approval plan. Decisions stay in the console.
    Plan {
        #[command(subcommand)]
        action: Plan,
    },
    /// Submit a device-to-device transfer or manage an existing job.
    Transfer(transfer::Transfer),
    Task {
        task_id: String,
    },
    /// Copy a local file to a device. Re-run to resume.
    Upload {
        device_id: String,
        path: String,
        local_file: PathBuf,
        #[command(flatten)]
        options: copy::Options,
    },
    /// Copy a file from a device and verify its SHA-256 before publication.
    Download {
        device_id: String,
        path: String,
        local_file: PathBuf,
        #[command(flatten)]
        options: copy::Options,
    },
}

#[derive(Subcommand)]
enum Work {
    List,
    Events,
    Show { id: String },
    Preview { file: PathBuf },
    Submit { file: PathBuf },
    Cancel { id: String },
}

#[derive(Subcommand)]
enum Plan {
    Preview { file: PathBuf },
    Show { id: String },
}

fn request_file(path: PathBuf) -> Result<Value> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(tw_protocol::MAX_BODY as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= tw_protocol::MAX_BODY, "请求文件过大");
    let body: Value = serde_json::from_slice(&bytes)?;
    ensure!(body.is_object(), "请求文件必须是 JSON 对象");
    Ok(body)
}

#[derive(clap::Args)]
struct Execution {
    device_id: String,
    #[arg(long, value_parser=clap::value_parser!(u32).range(1..=86400))]
    timeout: Option<u32>,
    #[arg(long)]
    ack_risk: bool,
    #[arg(required=true,num_args=1..,trailing_var_arg=true,allow_hyphen_values=true)]
    command: Vec<String>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

#[derive(Default, Deserialize)]
struct Config {
    mode: Option<lan::Mode>,
    #[serde(default)]
    transfer_aliases: HashMap<String, String>,
    server: Option<String>,
    token: Option<String>,
}

enum Route {
    Remote {
        base: Url,
        http: Client,
        token: HeaderValue,
    },
    Direct(lan::Direct),
}
struct Hub {
    route: Route,
    aliases: HashMap<String, String>,
}
impl Action {
    fn target(&self) -> Option<&str> {
        match self {
            Self::Exec(e) | Self::Start(e) => Some(&e.device_id),
            Self::Job { device_id, .. }
            | Self::Cancel { device_id, .. }
            | Self::FileList { device_id, .. }
            | Self::Upload { device_id, .. }
            | Self::Download { device_id, .. } => Some(device_id),
            _ => None,
        }
    }
}
impl Config {
    fn load(args: &Args) -> Result<Self> {
        if let Some(path) = &args.config {
            let raw = std::fs::read(path).context("无法读取控制端配置")?;
            serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("控制端配置 JSON 无效"))
        } else {
            Ok(Self::default())
        }
    }
}

fn server(raw: &str) -> Result<Url> {
    let mut base = Url::parse(raw).context("服务端地址无效")?;
    ensure!(
        base.username().is_empty()
            && base.password().is_none()
            && base.query().is_none()
            && base.fragment().is_none()
            && base.has_host(),
        "请使用服务端根地址"
    );
    let local = matches!(base.host(), Some(Host::Domain("localhost")))
        || matches!(base.host(),Some(Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(base.host(),Some(Host::Ipv6(ip)) if ip.is_loopback());
    ensure!(
        base.scheme() == "https" || base.scheme() == "http" && local,
        "非回环地址需要 HTTPS"
    );
    if !base.path().ends_with('/') {
        base.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid URL"))?
            .push("");
    }
    Ok(base)
}
impl Hub {
    fn new(args: &Args, config: Config) -> Result<Self> {
        let base = server(
            args.base
                .as_deref()
                .or(config.server.as_deref())
                .unwrap_or("http://127.0.0.1:8766"),
        )?;
        if args.token.is_none() && args.base.is_some() {
            ensure!(
                config.server.as_deref().map(server).transpose()?.as_ref() == Some(&base),
                "切换服务端时请单独指定 REMOTE_TOKEN"
            );
        }
        let mut token = HeaderValue::from_str(
            args.token
                .as_ref()
                .or(config.token.as_ref())
                .filter(|s| !s.trim().is_empty())
                .context("请设置 REMOTE_TOKEN 或指定 --config")?,
        )?;
        token.set_sensitive(true);
        let http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(90))
            .build()?;
        Ok(Self {
            route: Route::Remote { base, token, http },
            aliases: config.transfer_aliases,
        })
    }
    async fn task(&self, id: &str, tool: &str, args: Value) -> Result<Value> {
        if let Route::Direct(d) = &self.route {
            return d.task(id, tool, args).await;
        }
        let mut receipt = self
            .api(
                "api/tasks",
                Some(&json!({"device_id":id, "tool":tool, "arguments":args})),
            )
            .await?;
        receipt["route"] = json!("hub");
        Ok(receipt)
    }
    async fn execute(&self, exec: Execution, background: bool) -> Result<Value> {
        let tool = if background { "start_job" } else { "exec" };
        let mut params = json!({"command":exec.command});
        if let Some(t) = exec.timeout.or(background.then_some(3600)) {
            params["timeout"] = json!(t);
        }
        if exec.ack_risk {
            params["ack_risk"] = json!(true);
        }
        self.task(&exec.device_id, tool, params).await
    }
    async fn api(&self, path: &str, body: Option<&Value>) -> Result<Value> {
        let Route::Remote { base, http, token } = &self.route else {
            anyhow::bail!("当前操作需要 Hub")
        };
        let url = base.join(path)?;
        ensure!(
            url.origin() == base.origin() && url.path().starts_with(base.path()),
            "无效的 API 路径"
        );
        let request = match body {
            Some(value) => http.post(url).json(value),
            None => http.get(url),
        };
        let mut response = request
            .header("X-Control-Token", token.clone())
            .send()
            .await?;
        let status = response.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= MAX_FRAME + 1024 * 1024,
                "响应超过上限"
            );
            bytes.extend_from_slice(&chunk);
        }
        let value: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("HTTP {status} 服务端响应无效"))?;
        ensure!(
            status.is_success(),
            "HTTP {status} {}",
            value["error"].as_str().unwrap_or("请求失败")
        );
        Ok(value)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Args::parse();
    // Use rustls' default client handshake for the shared HTTPS/WSS
    // endpoint. Quinn also enables ring, so provider selection must be explicit.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("TLS provider already selected"))?;
    let cfg = Config::load(&args)?;
    let mode = args.mode.or(cfg.mode).unwrap_or_default();
    if let Action::Lan { action } = &args.action {
        ensure!(
            mode != lan::Mode::Hub,
            "Hub 模式不启用局域网，请指定 --mode lan"
        );
        let out = lan::manage(&lan::path(&args, &cfg)?, action).await?;
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    let book = if mode != lan::Mode::Hub
        && (args.action.target().is_some() || matches!(args.action, Action::List))
    {
        lan::read(&lan::path(&args, &cfg)?)?
    } else {
        None
    };
    if matches!(args.action, Action::List) {
        let list = lan::list(&args, cfg, mode, book).await?;
        if !args.json {
            for d in list["devices"].as_array().context("设备列表无效")? {
                let fields = [
                    "device_id",
                    "display_name",
                    "platform",
                    "status",
                    "last_seen",
                    "route",
                ]
                .map(|key| d[key].as_str().unwrap_or("").replace(char::is_control, " "));
                println!("{}", fields.join(" | "));
            }
            return Ok(());
        }
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    let direct = match (args.action.target(), book) {
        (Some(id), Some(b)) => b.route(id).await?,
        _ => None,
    };
    let hub = if let Some(d) = direct {
        Hub {
            route: Route::Direct(d),
            aliases: cfg.transfer_aliases,
        }
    } else {
        ensure!(
            mode != lan::Mode::Lan,
            "没有可用的局域网配对连接，或操作需要 Hub"
        );
        Hub::new(&args, cfg)?
    };
    let out = match args.action {
        Action::List | Action::Lan { .. } => unreachable!(),
        Action::Create { name, platform } => {
            let v = hub
                .api(
                    "api/admin/devices",
                    Some(&json!({"display_name":name,"platform":platform})),
                )
                .await?;
            if !args.json {
                println!(
                    "device_id: {}\nkey: {}\n私钥仅显示一次，请保存到设备配置。",
                    v["device_id"].as_str().context("缺少设备 ID")?,
                    v["key"].as_str().context("缺少配对私钥")?
                );
                return Ok(());
            }
            v
        }
        Action::Exec(exec) => hub.execute(exec, false).await?,
        Action::Start(exec) => hub.execute(exec, true).await?,
        Action::Job { device_id, job_id } => {
            hub.task(&device_id, "query_job", json!({"job_id":job_id}))
                .await?
        }
        Action::Cancel { device_id, job_id } => {
            hub.task(&device_id, "cancel_job", json!({"job_id":job_id}))
                .await?
        }
        Action::FileList { device_id, path } => {
            hub.task(&device_id, "file_list", json!({"path":path}))
                .await?
        }
        Action::Overview => hub.api("api/overview", None).await?,
        Action::Logs => hub.api("api/logs", None).await?,
        Action::Work { action } => match action {
            Work::List => hub.api("api/work", None).await?,
            Work::Events => hub.api("api/work/events", None).await?,
            Work::Preview { file } => {
                hub.api("api/work/preview", Some(&request_file(file)?))
                    .await?
            }
            Work::Submit { file } => hub.api("api/work", Some(&request_file(file)?)).await?,
            Work::Show { ref id } | Work::Cancel { ref id } => {
                ensure!(
                    valid_id(id) && !matches!(id.as_str(), "preview" | "events"),
                    "无效工作流编号"
                );
                let body =
                    matches!(action, Work::Cancel { .. }).then(|| json!({"action":"cancel"}));
                hub.api(&format!("api/work/{id}"), body.as_ref()).await?
            }
        },
        Action::Plan { action } => match action {
            Plan::Preview { file } => hub.api("api/plans", Some(&request_file(file)?)).await?,
            Plan::Show { id } => {
                ensure!(valid_id(&id), "无效计划编号");
                hub.api(&format!("api/plans/{id}"), None).await?
            }
        },
        Action::Transfer(input) => input.run(&hub).await?,
        Action::Task { task_id } => {
            ensure!(valid_id(&task_id), "无效任务 ID");
            hub.api(&format!("api/tasks/{task_id}"), None).await?
        }
        Action::Upload {
            device_id,
            local_file,
            path,
            options,
        } => copy::run(&hub, &device_id, &path, local_file, options, true).await?,
        Action::Download {
            device_id,
            path,
            local_file,
            options,
        } => copy::run(&hub, &device_id, &path, local_file, options, false).await?,
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_insecure_token_forwarding() {
        for raw in [
            "http://host.test",
            "https://u:p@host.test",
            "https://host.test/#token",
            "file:///tmp/x",
        ] {
            assert!(server(raw).is_err());
        }
        assert_eq!(
            server("https://host.test/hub").unwrap().as_str(),
            "https://host.test/hub/"
        );
        assert!(server("http://[::1]:8766").is_ok());
    }
}
