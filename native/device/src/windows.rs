//! Windows ownership checks for private configuration, trusted executables
//! and the local settings web server. Never authorize by process name alone.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    ffi::{OsStr, c_void},
    fs::File,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation, INHERIT_ONLY_ACE, IsValidSid,
        OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle},
    System::{
        RemoteDesktop::ProcessIdToSessionId,
        StationsAndDesktops::{
            GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
        },
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
    UI::{
        Shell::{IsUserAnAdmin, ShellExecuteW},
        WindowsAndMessaging::{SW_SHOWNORMAL, WSF_VISIBLE},
    },
};

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: this allocation was returned by a LocalAlloc-based Windows API.
        unsafe {
            LocalFree(self.0);
        }
    }
}

// The caller keeps the owner of this SID (a token buffer or a security descriptor) alive.
fn sid_text(sid: PSID) -> Result<String> {
    let mut ptr = null_mut();
    // SAFETY: callers provide an OS-owned SID from a live descriptor. The
    // returned string is nul terminated and freed after copying.
    unsafe {
        ensure!(
            !sid.is_null() && IsValidSid(sid) != 0 && ConvertSidToStringSidW(sid, &mut ptr) != 0,
            "invalid SID"
        );
        let _guard = Local(ptr.cast());
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        Ok(String::from_utf16(std::slice::from_raw_parts(ptr, len))?)
    }
}

fn user_sid(process: HANDLE) -> Result<String> {
    let mut handle = null_mut();
    let mut size = 0u32;
    // SAFETY: the process is current or opened for query. TokenUser reports
    // the allocation size. A pointer-aligned buffer owns the SID until copied.
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut handle) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let token = OwnedHandle::from_raw_handle(handle);
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut size);
        ensure!(
            (size_of::<TOKEN_USER>()..=65536).contains(&(size as usize)),
            "invalid token size"
        );
        let mut buf = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        let user = buf.as_mut_ptr().cast::<TOKEN_USER>();
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.cast(),
            size,
            &mut size,
        ) == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        sid_text((*user).User.Sid)
    }
}

pub enum Access {
    Parent,
    Program,
    Private,
}
fn system(sid: &str, me: &str) -> bool {
    sid == me
        || matches!(
            sid,
            "S-1-5-18"
                | "S-1-5-32-544"
                | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        )
}

pub fn trusted(path: &Path, mode: Access) -> Result<()> {
    let m = path.symlink_metadata()?;
    ensure!(m.file_attributes() & 0x400 == 0, "拒绝重解析点");
    let name = wide(path.as_os_str());
    let mut owner = null_mut();
    let mut acl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    const CONTROL: u32 = 0x000d_0140 | 0x5000_0000;
    const WRITE: u32 = CONTROL | 0x16;
    let deny = match mode {
        Access::Parent => CONTROL,
        Access::Program => WRITE,
        Access::Private => WRITE | 0x8000_0001,
    };
    // SAFETY: GetNamedSecurityInfoW owns owner, ACL and ACE memory in one
    // descriptor. GetAce bounds each entry. Inspect only ordinary allow ACEs
    // of sufficient length and fail closed for other granting ACE types.
    unsafe {
        let me = user_sid(GetCurrentProcess())?;
        let status = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32).into());
        }
        let _guard = Local(descriptor);
        ensure!(
            !acl.is_null() && system(&sid_text(owner)?, &me),
            "路径所有者或 DACL 不可信"
        );
        for index in 0..(*acl).AceCount {
            let mut ace = null_mut();
            ensure!(
                GetAce(acl, u32::from(index), &mut ace) != 0 && !ace.is_null(),
                "ACL 读取失败"
            );
            let header = ace.cast::<ACE_HEADER>().read_unaligned();
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            match header.AceType {
                1 | 6 | 10 | 12 => continue, // deny ACEs do not grant rights
                0 => {}
                _ => anyhow::bail!("无法验证此访问控制项"),
            }
            ensure!(
                usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>(),
                "无效 DACL"
            );
            let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
            if (*allowed).Mask & deny == 0 {
                continue;
            }
            let sid = sid_text(std::ptr::addr_of_mut!((*allowed).SidStart).cast())?;
            ensure!(
                system(&sid, &me) || matches!(sid.as_str(), "S-1-3-0" | "S-1-3-4"),
                "路径允许其他用户访问或修改"
            );
        }
    }
    Ok(())
}

pub fn private_file(file: &File) -> Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file is live and info is an initialized output structure.
    ensure!(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0
            && info.nNumberOfLinks == 1
            && info.dwFileAttributes & 0x410 == 0,
        "配置文件不能是链接或目录"
    );
    Ok(())
}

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
        Ok(
            user_sid(process.as_raw_handle())? == user_sid(GetCurrentProcess())?
                && peer_pid(local, peer)? == pid,
        )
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
