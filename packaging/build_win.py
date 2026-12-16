#!/usr/bin/env python3
"""在 Windows 本机用 .NET 10 SDK 和 Anaconda 重新打包设备端单文件 exe。

用法（Windows PowerShell，务必用 anaconda python）：
    %USERPROFILE%\\anaconda3\\python.exe build_win.py
    # 如不在默认位置，可用 CONDA_PYTHON 环境变量指定

产物：packaging/dist/team-workers-device-win.exe

【重要】必须用 anaconda 环境打包，不能用系统 Python/Python313：
  - anaconda: Python 3.11.15 + websockets 17.4 + OpenSSL 3.5.5 -> WS 正常
  - Python313: Python 3.13.12 + websockets 16.0 + OpenSSL 3.0.18 -> 握手被重置 WinError 64
  且必须 --add-binary 带上 libssl-3-x64.dll / libcrypto-3-x64.dll，否则运行时 _ssl DLL load failed。
  本脚本会自动切到 anaconda python 重执行（若当前不是）。
"""
from pathlib import Path
import os
import runpy
import subprocess
import sys

BASE = Path(__file__).resolve().parent
ROOT = BASE.parent
SRC = ROOT / "prototype" / "ws_remote"
OUT = BASE / "dist"
WS = OUT / "build-win"

# ---- 强制使用 anaconda python（TLS 栈正确）----
CONDA = Path(os.environ.get("CONDA_PYTHON", str(Path.home() / "anaconda3" / "python.exe")))
if sys.platform == "win32" and CONDA.exists() and Path(sys.executable).resolve() != CONDA.resolve():
    print("切换到 anaconda python 重执行：", CONDA, flush=True)
    rc = subprocess.run([str(CONDA), str(Path(__file__).resolve())]).returncode
    raise SystemExit(rc)

OUT.mkdir(parents=True, exist_ok=True)
WS.mkdir(parents=True, exist_ok=True)

# exec_server.py 兼容两种布局：prototype/exec_server.py（仓库结构）
# 与 Downloads/exec_server.py（公司电脑临时构建结构）
exec_server = ROOT / "prototype" / "exec_server.py"
if not exec_server.exists():
    alt = Path(os.environ.get("EXEC_SERVER_ALT", str(Path.home() / "Downloads" / "exec_server.py")))
    if alt.exists():
        exec_server = alt
if not exec_server.exists():
    raise SystemExit("找不到 exec_server.py")

# SSL DLL（anaconda 环境）
dll_dir = Path(os.environ.get("CONDA_DLL_DIR", str(CONDA.parent / "Library" / "bin")))
libssl = dll_dir / "libssl-3-x64.dll"
libcrypto = dll_dir / "libcrypto-3-x64.dll"
# ctypes 依赖：anaconda 的 _ctypes.pyd 链接 Library/bin/ffi.dll，
# PyInstaller 不会自动收集，漏掉时 exe 里 import ctypes 会报
# 「DLL load failed while importing _ctypes」，表现为设备端启动即崩溃。
libffi = dll_dir / "ffi.dll"
if sys.platform == "win32" and (not libssl.exists() or not libcrypto.exists()):
    raise SystemExit("找不到 anaconda SSL DLL：%s / %s" % (libssl, libcrypto))
if sys.platform == "win32" and not libffi.exists():
    raise SystemExit("找不到 ctypes 依赖 DLL：%s" % libffi)

# 与使用中的客户端版本保持一致。第四段记录同一产品版本的打包序号。
release = runpy.run_path(str(SRC / "tw_version.py"))
version = release["VERSION"]
components = (*map(int, version.split(".")), release["BUILD_NUMBER"])
if len(components) != 4 or any(not 0 <= n <= 65535 for n in components):
    raise ValueError("Invalid Windows version")
version_file = WS / "version.txt"
version_file.write_text(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={components}, prodvers={components}),
  kids=[
    StringFileInfo([StringTable("040904b0", [
      StringStruct("FileDescription", "team-workers Device"),
      StringStruct("FileVersion", "{version}"),
      StringStruct("ProductName", "team-workers"),
      StringStruct("ProductVersion", "{version}"),
      StringStruct("OriginalFilename", "team-workers-device-win.exe")
    ])]),
    VarFileInfo([VarStruct("Translation", [1033, 1200])])
  ]
)
""", encoding="utf-8")

subprocess.run([sys.executable, "-c", "import aiortc, cryptography"], check=True)
quic = runpy.run_path(str(BASE / "build_quic.py"))["build"]()
tools = runpy.run_path(str(BASE / "prepare_tools.py"))["prepare"]()
cmd = [
    sys.executable, "-m", "PyInstaller", "--onefile", "--clean", "--noconfirm",
    "--name", "team-workers-device-win",
    "--version-file", str(version_file),
    "--add-binary", f"{quic};.",
    "--add-data", f"{tools};toolchain",
    "--add-data", f"{exec_server};.",
    "--add-data", f"{SRC / 'ui' / 'device.html'};ui",
    "--add-data", f"{SRC / 'ui' / 'theme.css'};ui",
]
if sys.platform == "win32":
    project = SRC / "windows" / "TeamWorkers.Desktop.csproj"
    checks = WS / "desktop-checks"
    publish = WS / "desktop-runtime"
    name = "TeamWorkers.Desktop.exe"
    # PowerShell Start-Process -Wait also waits for descendant build servers.
    common = [str(project), "-c", "Release", "--nologo", "--disable-build-servers",
              f"-p:Version={version}"]
    subprocess.run(["dotnet", "build", *common, "-p:OfflineChecks=true", "-o", str(checks)], check=True)
    subprocess.run([str(checks / name)], check=True, timeout=30)
    subprocess.run(["dotnet", "publish", *common, "--self-contained", "true", "-o", str(publish)], check=True)
    helper = publish / name
    # Exercise the published WinExe with redirected output, as used by the Python client.
    runtime = subprocess.check_output([str(helper), "--runtime-version"], timeout=45).strip()
    if not runtime.startswith(b"10."):
        raise RuntimeError("Expected a self-contained .NET 10 desktop helper")
    print("Desktop runtime", runtime.decode("ascii"), flush=True)
    cmd += ["--add-data", f"{helper};."]
    cmd += ["--add-binary", f"{libssl};.", "--add-binary", f"{libcrypto};.",
            "--add-binary", f"{libffi};."]
cmd += [
    # The binary channel never converts video frames to NumPy arrays. Exclude
    # Anaconda’s optional NumPy/MKL stack pulled in by the PyAV hook.
    "--exclude-module", "numpy",
    "--collect-all", "aiortc", "--collect-all", "aioice", "--collect-all", "av", "--collect-all", "pylibsrtp",
    "--hidden-import", "websockets",
    "--hidden-import", "exec_server",
    "--hidden-import", "docker_policy",
    "--hidden-import", "ctypes",
    "--hidden-import", "shlex",
    "--hidden-import", "locale",
    "--hidden-import", "signal",
    "--hidden-import", "subprocess",
    "--hidden-import", "tempfile",
    "--hidden-import", "threading",
    "--hidden-import", "uuid",
    "--hidden-import", "hmac",
    "--hidden-import", "http.server",
    "--workpath", str(WS),
    "--specpath", str(WS),
    "--distpath", str(OUT),
    str(SRC / "device.py"),
]

print("打包（env: %s）：" % sys.version.split()[0], " ".join(str(c) for c in cmd), flush=True)
subprocess.run(cmd, cwd=str(SRC), check=True)
binary = OUT / "team-workers-device-win.exe"
if sys.platform == "win32":
    embedded = subprocess.check_output([str(binary), "--desktop-version"], timeout=90).strip()
    if embedded != runtime:
        raise RuntimeError("Bundled desktop runtime mismatch")
    print("Verified embedded .NET", embedded.decode("ascii"))
print("完成：", binary)
