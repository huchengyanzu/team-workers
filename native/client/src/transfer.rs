//! A native controller can submit and observe Hub jobs without reading either
//! endpoint's files. The first colon is the separator even on Windows.
use super::{Hub, valid_id};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{collections::HashMap, time::Duration};
use tokio::time::{sleep, timeout};

const API: &str = "api/transfers";

#[derive(clap::Args)]
pub struct Transfer {
    /// SOURCE:PATH TARGET:PATH ... or list, status, wait, pause, resume, cancel, retry.
    #[arg(required=true, num_args=1..=33)]
    items: Vec<String>,
    #[arg(long)]
    key: Option<String>,
    #[arg(long, value_parser=["auto", "direct", "relay"])]
    route: Option<String>,
    #[arg(long, value_parser=clap::value_parser!(u64).range(1..=1<<50))]
    limit_bps: Option<u64>,
    #[arg(long)]
    overwrite: bool,
    #[arg(long)]
    ack_risk: bool,
    /// Limit only the wait, in seconds. The Hub job keeps running.
    #[arg(long, value_parser=clap::value_parser!(u32).range(1..))]
    timeout: Option<u32>,
}

fn endpoint(item: &str, aliases: &HashMap<String, String>) -> Result<Value> {
    let (name, path) = item.split_once(':').context("请使用 设备:路径")?;
    let name = name.trim();
    ensure!(
        !name.is_empty() && !path.trim().is_empty() && !item.contains('\0'),
        "设备和路径不能为空"
    );
    let id = match aliases.get(name) {
        Some(alias) => {
            ensure!(
                alias.strip_prefix("dev-").is_some_and(valid_id),
                "transfer_aliases 需要映射到设备 ID"
            );
            alias.as_str()
        }
        None => name,
    };
    Ok(json!({"device_id":id, "path":path}))
}

fn receipt(job: &Value) -> Result<()> {
    ensure!(
        job["id"].as_str().is_some_and(valid_id)
            && matches!(
                job["state"].as_str(),
                Some("queued" | "running" | "paused" | "completed" | "failed" | "canceled")
            ),
        "无效的传输回执"
    );
    Ok(())
}

async fn poll(hub: &Hub, id: &str, action: &str) -> Result<Value> {
    let mut interval = Duration::from_millis(250);
    loop {
        let job = match action {
            "status" | "wait" => hub.api(&format!("{API}/{id}"), None).await?,
            _ => {
                hub.api(&format!("{API}/{id}/{action}"), Some(&json!({})))
                    .await?
            }
        };
        receipt(&job)?;
        ensure!(job["id"] == id, "Hub 返回的任务编号不匹配");
        if action != "wait"
            || matches!(
                job["state"].as_str(),
                Some("completed" | "failed" | "canceled")
            )
        {
            return Ok(job);
        }
        sleep(interval).await;
        interval = (interval * 2).min(Duration::from_secs(5));
    }
}

impl Transfer {
    pub async fn run(self, hub: &Hub) -> Result<Value> {
        let action = self.items[0].as_str();
        ensure!(
            action == "wait" || self.timeout.is_none(),
            "--timeout 仅适用于 wait"
        );
        let management = matches!(
            action,
            "list" | "status" | "wait" | "pause" | "resume" | "cancel" | "retry"
        );
        if management {
            ensure!(
                self.route.is_none()
                    && self.limit_bps.is_none()
                    && self.key.is_none()
                    && !self.overwrite
                    && !self.ack_risk,
                "管理任务时不能指定提交选项"
            );
            if action != "list" {
                ensure!(
                    self.items.len() == 2 && valid_id(&self.items[1]),
                    "请提供一个传输任务 ID"
                );
                let pending = poll(hub, &self.items[1], action);
                let result = if let Some(secs) = self.timeout {
                    timeout(Duration::from_secs(secs.into()), pending)
                        .await
                        .context("等待超时，可用 transfer status 续查，传输任务未取消")??
                } else {
                    pending.await?
                };
                if action == "wait"
                    && !(result["state"] == "completed" && result["verified"] == true)
                {
                    println!("{}", serde_json::to_string_pretty(&result)?);
                    anyhow::bail!("任务未完成或校验失败");
                }
                return Ok(result);
            }
            ensure!(self.items.len() == 1, "用法 transfer list");
        }
        let body = if management {
            None
        } else {
            ensure!(self.items.len() >= 2, "请指定源和至少一个目标");
            let source = endpoint(action, &hub.aliases)?;
            let targets = self.items[1..]
                .iter()
                .map(|s| endpoint(s, &hub.aliases))
                .collect::<Result<Vec<_>>>()?;
            let mut data = json!({"source":source, "targets":targets, "route":self.route.as_deref().unwrap_or("auto"),
                                  "limit_bps":self.limit_bps.unwrap_or(0), "overwrite":self.overwrite, "ack_risk":self.ack_risk});
            if let Some(key) = self.key {
                ensure!(!key.trim().is_empty() && key.len() <= 128, "无效的幂等键");
                data["key"] = json!(key);
            }
            Some(data)
        };
        let response = hub.api(API, body.as_ref()).await?;
        let jobs = response["transfers"].as_array().context("无效的传输列表")?;
        ensure!(
            management || jobs.len() == self.items.len() - 1,
            "返回的任务数与目标数量不符，请用 transfer list 核对"
        );
        jobs.iter().try_for_each(receipt)?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_drive_and_alias() {
        let aliases = HashMap::from([("office".into(), "dev-example".into())]);
        assert_eq!(
            endpoint(r"office:D:\试验 1\", &aliases).unwrap(),
            json!({"device_id":"dev-example","path":r"D:\试验 1\"})
        );
        for invalid in ["empty:", ":file", "bad", "a:\0"] {
            assert!(endpoint(invalid, &aliases).is_err());
        }
    }
}
