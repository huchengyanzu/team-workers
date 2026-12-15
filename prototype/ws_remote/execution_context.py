"""Execution constraints for the local device process. Never impersonate another user."""
import os
import getpass


def windows_context(session, elevated, interactive):
    modes = ["current"]
    if elevated is True:
        modes.append("admin")
    elif elevated is False:
        modes.append("normal")
    if interactive and session and not elevated and elevated is not None:
        modes.append("desktop")
    return {"modes": modes, "session_id": session, "elevated": elevated,
            "interactive": bool(interactive and session)}


def execution_context():
    context = {"modes": ["current"]}
    try:
        context["user"] = getpass.getuser()
    except (OSError, KeyError):
        pass
    if os.name != "nt":
        return context
    try:
        import ctypes as c
        from ctypes import wintypes as w
        kernel = c.WinDLL("kernel32", use_last_error=True)
        user = c.WinDLL("user32", use_last_error=True)
        session = w.DWORD()
        if not kernel.ProcessIdToSessionId(os.getpid(), c.byref(session)):
            return context
        user.GetProcessWindowStation.restype = w.HANDLE
        station = user.GetProcessWindowStation()
        flags = (w.DWORD * 3)()
        needed = w.DWORD()
        visible = station and user.GetUserObjectInformationW(
            w.HANDLE(station), 1, c.byref(flags), c.sizeof(flags), c.byref(needed))
        elevated = bool(c.WinDLL("shell32").IsUserAnAdmin())
        context.update(windows_context(session.value, elevated, bool(visible and flags[2] & 1)))
    except (OSError, AttributeError):
        pass
    return context


def mode_error(mode, context):
    if mode in context.get("modes", []):
        return None
    if mode == "admin":
        return "管理员模式不可用，请在设备本机通过 UAC 启动管理员实例"
    if mode == "desktop":
        return "需要在已登录用户的普通交互桌面运行设备端，无法从服务会话启动桌面任务"
    return "当前权限与请求的执行模式不匹配"
