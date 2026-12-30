//! Offline diagnostics for the signed-in Windows user. No pairing or network.
#![windows_subsystem = "windows"]
use std::{env, ffi::c_void, ptr};

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxW(hwnd: *mut c_void, body: *const u16, title: *const u16, flags: u32) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
}

fn report() -> String {
    let mut session = 0;
    // SAFETY: only reads this process's session and the local display metrics.
    let (active, screens, width, height) = unsafe {
        (
            ProcessIdToSessionId(std::process::id(), &mut session) != 0 && session != 0,
            GetSystemMetrics(80),
            GetSystemMetrics(0),
            GetSystemMetrics(1),
        )
    };
    let tools = ["git", "python", "node", "pwsh"]
        .iter()
        .map(|tool| {
            let installed = env::split_paths(&env::var_os("PATH").unwrap_or_default())
                .any(|dir| dir.is_absolute() && dir.join(format!("{tool}.exe")).is_file());
            format!(
                "{}    {}",
                tool,
                if installed {
                    "已找到"
                } else {
                    "未在 PATH 中找到"
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "Windows · {}    {} {session}\n显示器 {screens} 台    主屏 {width} × {height}\n\n{tools}\n\n需要协助时，请按 Win + Ctrl + Q 打开 Windows 快速助手，核对协助人后再决定是否共享屏幕。\n\n此诊断只在本机运行，不会共享屏幕或上传信息。",
        env::consts::ARCH,
        if active {
            "登录会话"
        } else {
            "非交互会话"
        }
    )
}

fn main() {
    let body: Vec<u16> = report().encode_utf16().chain([0]).collect();
    let title: Vec<u16> = "team-workers · Rust 本机诊断与协助"
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: both UTF-16 arrays remain valid through the synchronous dialog.
    unsafe {
        MessageBoxW(ptr::null_mut(), body.as_ptr(), title.as_ptr(), 0x40);
    }
}
