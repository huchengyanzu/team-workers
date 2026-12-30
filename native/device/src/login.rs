//! Preferences for the current user's existing macOS device login item.
//! Keep its arguments, runtime environment and current session intact.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{os::unix::fs::MetadataExt, path::Path, time::Duration};
use tokio::process::Command;

const LABEL: &str = "com.teamworkers.device";

fn owns_job(job: &Value, exe: &Path, config: &Path) -> bool {
    let Some(args) = job["ProgramArguments"].as_array() else {
        return false;
    };
    let Some(program) = args.first().and_then(Value::as_str) else {
        return false;
    };
    let mut configs = args.windows(2).filter(|pair| pair[0] == "--config");
    job["Label"] == LABEL
        && job["RunAtLoad"] == true
        && job.get("Program").is_none_or(|p| p == program)
        && Path::new(program) == exe
        && configs
            .next()
            .and_then(|pair| pair[1].as_str())
            .map(Path::new)
            == Some(config)
        && configs.next().is_none()
}

// A launchd override takes precedence over Disabled in the plist. A running
// process alone says nothing about what should happen at the next login.
fn enabled(output: &str, default: bool) -> Result<bool> {
    ensure!(
        output.contains("disabled services") && output.contains('}'),
        "无法识别登录项状态"
    );
    for line in output.lines() {
        let Some((label, state)) = line.split_once("=>") else {
            continue;
        };
        if label.trim().trim_matches('"') == LABEL {
            return match state.trim() {
                "disabled" | "true" => Ok(false),
                "enabled" | "false" => Ok(true),
                _ => anyhow::bail!("无法识别设备登录项状态"),
            };
        }
    }
    Ok(default)
}

async fn invoke(cmd: &mut Command) -> Result<Vec<u8>> {
    let out = tokio::time::timeout(Duration::from_secs(4), cmd.kill_on_drop(true).output())
        .await
        .context("读取或设置登录项超时")?
        .context("无法访问 macOS 登录项")?;
    ensure!(
        out.status.success(),
        "无法管理设备登录项，请检查系统设置中的登录项与扩展"
    );
    Ok(out.stdout)
}

async fn read(domain: &str, default: bool) -> Result<bool> {
    let bytes = invoke(Command::new("/bin/launchctl").args(["print-disabled", domain])).await?;
    enabled(&String::from_utf8_lossy(&bytes), default)
}

pub async fn preference(config: &Path, change: Option<bool>) -> Result<Value> {
    let uid = nix::unistd::geteuid().as_raw();
    let plist = std::env::home_dir()
        .context("无法读取用户目录")?
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"));
    if !plist.try_exists()? {
        ensure!(change.is_none(), "找不到当前用户的设备登录项");
        return Ok(json!({"platform":"mac","supported":false,"enabled":false,
            "hint":"没有安装设备端登录项，可在“系统设置 → 通用 → 登录项与扩展”中添加设备端 App。"}));
    }
    crate::config::check_parents(&plist)?;
    let meta = plist.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == uid && meta.mode() & 0o022 == 0 && meta.len() <= 64 * 1024,
        "设备登录项文件权限或格式有误"
    );
    let raw = invoke(
        Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-", "--"])
            .arg(plist),
    )
    .await?;
    let job: Value = serde_json::from_slice(&raw).context("无法解析设备登录项")?;
    if !owns_job(&job, &std::env::current_exe()?, config) {
        ensure!(change.is_none(), "登录项属于其他程序或配置");
        return Ok(json!({"platform":"mac","supported":false,"enabled":false,
            "hint":"登录项指向其他设备端或配置，请从已安装的设备端打开设置。"}));
    }
    let domain = format!("gui/{uid}");
    let default = job["Disabled"] != true;
    let mut active = read(&domain, default).await?;
    if let Some(want) = change.filter(|&want| want != active) {
        let action = if want { "enable" } else { "disable" };
        invoke(
            Command::new("/bin/launchctl")
                .arg(action)
                .arg(format!("{domain}/{LABEL}")),
        )
        .await?;
        active = read(&domain, default).await?;
        ensure!(active == want, "登录项设置未生效，请检查系统设置");
    }
    Ok(
        json!({"ok":true,"platform":"mac","enabled":active,"supported":true,
        "hint":"下次登录时生效，不会中断当前连接。"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_applies_only_to_the_device() {
        let output = |state| {
            format!(
                "disabled services = {{\n \"{LABEL}.other\" => disabled\n \"{LABEL}\" => {state}\n}}"
            )
        };
        assert!(!enabled(&output("disabled"), true).unwrap());
        assert!(enabled(&output("enabled"), false).unwrap());
        assert!(enabled("disabled services = {\n}", true).unwrap());
        assert!(!enabled("disabled services = {\n}", false).unwrap());
        assert!(enabled(&output("unknown"), true).is_err());
        assert!(enabled("", true).is_err());
    }

    #[test]
    fn only_the_current_program_and_config_are_eligible() {
        let exe = Path::new("/Applications/My Device");
        let cfg = Path::new("/Users/test/device.json");
        let mut job = json!({"Label":LABEL,"RunAtLoad":true,"ProgramArguments":[exe,"--config",cfg,"--no-browser"]});
        assert!(owns_job(&job, exe, cfg));
        assert!(!owns_job(&job, exe, Path::new("/tmp/config")));
        assert!(!owns_job(&job, Path::new("/tmp/device"), cfg));
        job["Program"] = json!("/tmp/other");
        assert!(!owns_job(&job, exe, cfg));
    }
}
