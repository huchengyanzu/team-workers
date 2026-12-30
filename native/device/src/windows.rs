//! Windows local settings web server and desktop context.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    mem::size_of,
    os::windows::io::{FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};
use tw_files::windows::wide;
pub use tw_files::windows::{Access, private_file, trusted};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    },
    System::{
        RemoteDesktop::ProcessIdToSessionId,
        StationsAndDesktops::{
            GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
        },
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    },
    UI::{
        Shell::{IsUserAnAdmin, ShellExecuteW},
        WindowsAndMessaging::{SW_SHOWNORMAL, WSF_VISIBLE},
    },
};
fn peer_pid(local: u16, peer: u16) -> Result<u32> {
    let mut size = 0u32;
    // SAFETY: query required bytes, allocate enough DWORDs for the table,
    // then validate its count before viewing any MIB_TCPROW_OWNER_PID.
    unsafe {
        GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            2,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        );
        ensure!(
            (4..=64 * 1024 * 1024).contains(&size),
            "invalid TCP table size"
        );
        let mut buf = vec![0u32; (size as usize).div_ceil(4)];
        let success = GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            2,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        ) == 0;
        let count = buf[0] as usize;
        ensure!(
            success && count <= (buf.len() - 1) * 4 / size_of::<MIB_TCPROW_OWNER_PID>(),
            "TCP table unavailable"
        );
        let rows =
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), count);
        rows.iter()
            .find(|row| {
                row.dwState == 5
                    && row.dwLocalAddr == 0x0100_007f
                    && row.dwRemoteAddr == 0x0100_007f
                    && u16::from_be(row.dwLocalPort as u16) == peer
                    && u16::from_be(row.dwRemotePort as u16) == local
            })
            .map(|row| row.dwOwningPid)
            .filter(|&id| id != 0)
            .context("no matching local connection")
    }
}
pub fn same_user(local: u16, peer: u16) -> Result<bool> {
    let pid = peer_pid(local, peer)?;
    // SAFETY: OpenProcess returns a new process handle or NULL. Keep it
    // alive while rechecking the connection to avoid PID recycling.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Ok(false);
        }
        let process = OwnedHandle::from_raw_handle(handle);
        Ok(tw_files::windows::same_user(&process)? && peer_pid(local, peer)? == pid)
    }
}

pub fn open_url(url: &str) {
    let target = wide(OsStr::new(url));
    // SAFETY: only the internally generated loopback settings URL reaches here.
    unsafe {
        ShellExecuteW(
            null_mut(),
            null(),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
    }
}

pub fn execution_context() -> Value {
    let mut value =
        json!({"user":std::env::var("USERNAME").unwrap_or_default(),"modes":["current"]});
    let mut session = 0u32;
    let mut flags = USEROBJECTFLAGS::default();
    let mut needed = 0u32;
    // SAFETY: read metadata about this process only. Modes describe the
    // current token/session and never switch account or request elevation.
    unsafe {
        if ProcessIdToSessionId(std::process::id(), &mut session) == 0 {
            return value;
        }
        let station = GetProcessWindowStation();
        let interactive = session != 0
            && !station.is_null()
            && GetUserObjectInformationW(
                station,
                UOI_FLAGS,
                (&mut flags as *mut USEROBJECTFLAGS).cast(),
                size_of::<USEROBJECTFLAGS>() as u32,
                &mut needed,
            ) != 0
            && flags.dwFlags & (WSF_VISIBLE as u32) != 0;
        let elevated = IsUserAnAdmin() != 0;
        value["session_id"] = json!(session);
        value["interactive"] = json!(interactive);
        value["elevated"] = json!(elevated);
        value["modes"] = if elevated {
            json!(["current", "admin"])
        } else if interactive {
            json!(["current", "normal", "desktop"])
        } else {
            json!(["current", "normal"])
        };
    }
    value
}
