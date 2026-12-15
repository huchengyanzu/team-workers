// Adapted from WinDesk v3 for attended application testing.
using Forms = System.Windows.Forms;
using System.Web.Script.Serialization;
using System.Security.Principal;
using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Automation;

internal static partial class WinDesk
{
    const string U = "user32.dll";
    [StructLayout(LayoutKind.Sequential)]
    struct Pt
    {
        public int x, y;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Rect
    {
        public int l, t, r, b;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Mouse
    {
        public int x, y; public uint data, flags, time; public UIntPtr extra;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Input
    {
        public uint type; public Mouse mouse;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Gui
    {
        public int size, flags; public IntPtr active, focus, capture, menu, move, caret; public Rect rect;
    }
    [DllImport(U)] static extern bool GetGUIThreadInfo(uint thread, ref Gui info);
    [DllImport(U)] static extern uint GetWindowThreadProcessId(IntPtr w, out int p);
    [DllImport(U)] static extern bool IsWindowVisible(IntPtr h);
    [DllImport(U)] static extern bool IsWindowEnabled(IntPtr h);
    [DllImport(U)] static extern bool IsIconic(IntPtr h);
    [DllImport(U)] static extern bool IsZoomed(IntPtr h);
    [DllImport(U)] static extern bool GetClientRect(IntPtr h, out Rect r);
    [DllImport(U)] static extern bool ClientToScreen(IntPtr h, ref Pt p);
    [DllImport(U)] static extern IntPtr GetAncestor(IntPtr h, uint flags);
    [DllImport(U)] static extern IntPtr GetForegroundWindow();
    [DllImport(U)] static extern IntPtr WindowFromPoint(Pt p);
    [DllImport(U)] static extern bool GetCursorPos(out Pt p);
    [DllImport(U)] static extern bool SetCursorPos(int x, int y);
    [DllImport(U)] static extern short GetAsyncKeyState(int key);
    [DllImport(U)] static extern uint SendInput(uint n, Input[] input, int size);
    [DllImport(U)] static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
    [DllImport(U)] static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport(U)] static extern bool CloseDesktop(IntPtr d);
    [DllImport(U, CharSet = CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr d, int index, StringBuilder s, int len, out int needed);
    [DllImport(U)] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr state);
    [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int key, out int val, int size);
    [DllImport("wtsapi32.dll")] static extern bool WTSQuerySessionInformation(IntPtr server, int id, int key, out IntPtr buffer, out int count);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr buffer);
    static int session;
    [DllImport("wtsapi32.dll", ExactSpelling = true)] static extern bool WTSQuerySessionInformationW(IntPtr server, int id, int key, out IntPtr buffer, out int count);
    // WTSSessionInfoEx level 1. The union starts at byte 8 (LARGE_INTEGER alignment).
    // Only inspect the numeric header, never copy account or station strings.
    static string ReadLockState(IntPtr data, int size, int id, Version version)
    {
        if (id <= 0 || data == IntPtr.Zero || size < 20 || version < new Version(6, 2))
            return "unknown";
        if (Marshal.ReadInt32(data, 0) != 1 || Marshal.ReadInt32(data, 8) != id)
            return "unknown";
        int flags = Marshal.ReadInt32(data, 16);
        if (flags == 0)
            return "locked";
        return flags == 1 && Marshal.ReadInt32(data, 12) == 0 ? "unlocked" : "unknown";
    }
    static string LockState()
    {
        IntPtr data = IntPtr.Zero;
        int size;
        try
        {
            if (session <= 0 || !WTSQuerySessionInformationW(IntPtr.Zero, session, 25, out data, out size))
                return "unknown";
            return ReadLockState(data, size, session, Environment.OSVersion.Version);
        }
        catch (Exception) { return "unknown"; }
        finally { if (data != IntPtr.Zero) WTSFreeMemory(data); }
    }
    static void RequirePhysical()
    {
        string state = LockState();
        Need(state != "locked", "LOCKED");
        Need(state == "unlocked", "LOCK_UNKNOWN");
        Need(Active(), "DESKTOP");
    }
    static bool Active()
    {
        IntPtr data;
        int size;
        if (session <= 0 || !Environment.UserInteractive || !WTSQuerySessionInformation(IntPtr.Zero, session, 8, out data, out size))
            return false;
        try
        {
            if (size < 4 || Marshal.ReadInt32(data) != 0)
                return false;
        }
        finally { WTSFreeMemory(data); }
        IntPtr d = OpenInputDesktop(0, false, 1);
        if (d == IntPtr.Zero)
            return false;
        try
        {
            var s = new StringBuilder(128);
            int n;
            return GetUserObjectInformation(d, 2, s, 256, out n) && s.ToString() == "Default";
        }
        finally { CloseDesktop(d); }
    }
    static void Need(bool v, string code)
    {
        if (!v)
            throw new InvalidOperationException(code);
    }
    static int Owner(IntPtr w)
    {
        int id;
        return GetWindowThreadProcessId(w, out id) == 0 ? 0 : id;
    }
    static bool Visible(IntPtr h)
    {
        int cloak;
        return IsWindowVisible(h) && GetAncestor(h, 2) == h && DwmGetWindowAttribute(h, 14, out cloak, 4) == 0 && cloak == 0;
    }
    static string Sha(byte[] bytes)
    {
        using (var a = SHA256.Create())
            return BitConverter.ToString(a.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
    }
    static string Stamp(Process p)
    {
        return p.StartTime.ToUniversalTime().Ticks.ToString();
    }
    static string Handle(IntPtr h)
    {
        return "0x" + h.ToInt64().ToString("X");
    }
    static object Info(IntPtr h, Process p, Rect r)
    {
        return new
        {
            pid = p.Id,
            hwnd = Handle(h),
            stamp = Stamp(p),
            width = r.r,
            height = r.b,
            foreground = h == GetForegroundWindow(),
            enabled = IsWindowEnabled(h),
            minimized = IsIconic(h),
            maximized = IsZoomed(h)
        };
    }
    // Called once per desktop check. Revalidate after blocking work or changes of focus.
    static Rect CheckWindow(Choice c, bool interact, Rect expected)
    {
        var p = c.process;
        var h = c.handle;
        Need(!p.HasExited && p.SessionId == session && Owner(h) == p.Id && c.stamp == Stamp(p), "OWNER");
        Need(Visible(h) && !IsIconic(h) && (!interact || IsWindowEnabled(h)), "VISIBLE");
        Rect r;
        Need(GetClientRect(h, out r) && r.r > 0 && r.b > 0 && r.r < 20000 && r.b < 20000, "SIZE");
        Need(expected.r == 0 || (expected.r == r.r && expected.b == r.b), "RESIZED");
        return r;
    }
    static void Hit(IntPtr h, Process p, Pt pt)
    {
        Gui gui = new Gui { size = Marshal.SizeOf(typeof(Gui)) };
        Need(GetGUIThreadInfo(0, ref gui) && gui.active == h && gui.capture == IntPtr.Zero && gui.menu == IntPtr.Zero && gui.move == IntPtr.Zero, "BUSY");
        IntPtr child = WindowFromPoint(pt);
        Need(GetForegroundWindow() == h && Owner(child) == p.Id && GetAncestor(child, 2) == h && IsWindowEnabled(child) && IsWindowVisible(child), "COVERED");
    }
    static void KeysUp()
    {
        foreach (int key in new[] { 1, 2, 4, 5, 6, 16, 17, 18, 91, 92 })
            Need((GetAsyncKeyState(key) & 0x8000) == 0, "BUSY");
    }
    static void Click(Choice c, int x, int y, Rect r, string hash)
    {
        var h = c.handle;
        var p = c.process;
        Need(x >= 0 && y >= 0 && x < r.r && y < r.b, "POINT");
        Pt pt = new Pt { x = x, y = y };
        Need(ClientToScreen(h, ref pt), "POINT");
        RequirePhysical();
        KeysUp();
        Hit(h, p, pt);
        var first = PointTarget(AutomationElement.FromHandle(h), p.Id, pt, hash);
        Need(first.Current.ControlType == ControlType.Button, "BUTTON_ONLY");
        Guard(c, r);
        Need(SetCursorPos(pt.x, pt.y), "POINT");
        Thread.Sleep(70);
        Guard(c, r);
        Pt now;
        Pt again = new Pt { x = x, y = y };
        Need(GetCursorPos(out now) && ClientToScreen(h, ref again) && now.x == pt.x && now.y == pt.y && again.x == pt.x && again.y == pt.y, "MOVED");
        KeysUp();
        Hit(h, p, pt);
        var root = AutomationElement.FromHandle(h);
        var button = PointTarget(root, p.Id, pt, hash);
        Need(Automation.Compare(first, button) && button.Current.ControlType == ControlType.Button, "BUTTON_ONLY");
        RequirePointHit(root, button, pt, p.Id);
        var pair = new Input[2];
        pair[0].mouse.flags = 2;
        pair[1].mouse.flags = 4;
        Guard(c, r);
        again = new Pt { x = x, y = y };
        Need(ClientToScreen(h, ref again) && again.x == pt.x && again.y == pt.y, "MOVED");
        Need(GetCursorPos(out now) && now.x == pt.x && now.y == pt.y, "MOVED");
        KeysUp();
        Hit(h, p, pt);
        Need(SendInput(2, pair, Marshal.SizeOf(typeof(Input))) == 2, "INPUT_UNKNOWN");
    }
    static void RequirePointHit(AutomationElement root, AutomationElement target, Pt pt, int pid)
    {
        var at = AutomationElement.FromPoint(new System.Windows.Point(pt.x, pt.y));
        bool found = false;
        for (int depth = 0; at != null && depth < 80; depth++)
        {
            Need(at.Current.ProcessId == pid && !at.Current.IsPassword, "NO_HIT");
            if (Automation.Compare(at, target))
                found = true;
            if (Automation.Compare(at, root))
            {
                Need(found, "NO_HIT");
                return;
            }
            at = TreeWalker.RawViewWalker.GetParent(at);
        }
        Need(false, "NO_HIT");
    }
    static void Invoke(Choice c, string hash, Rect r)
    {
        var h = c.handle;
        var p = c.process;
        var root = AutomationElement.FromHandle(h);
        var condition = new AndCondition(new PropertyCondition(AutomationElement.ProcessIdProperty, p.Id),
            new PropertyCondition(AutomationElement.IsInvokePatternAvailableProperty, true),
            new PropertyCondition(AutomationElement.IsOffscreenProperty, false));
        AutomationElement match = null;
        foreach (AutomationElement a in root.FindAll(TreeScope.Descendants, condition))
        {
            if (a.Current.IsPassword || Sha(Encoding.UTF8.GetBytes(a.Current.Name)) != hash)
                continue;
            Need(match == null, "AMBIGUOUS");
            match = a;
        }
        Need(match != null, "NO_CONTROL");
        Need(match.Current.ControlType == ControlType.Button, "BUTTON_ONLY");
        Need(match.Current.IsEnabled && match.Current.ProcessId == p.Id, "DISABLED");
        object pattern;
        Need(match.TryGetCurrentPattern(InvokePattern.Pattern, out pattern), "NO_INVOKE");
        System.Windows.Point q;
        Need(match.TryGetClickablePoint(out q), "POINT");
        Pt pt = new Pt { x = (int)Math.Round(q.X), y = (int)Math.Round(q.Y) };
        RequirePointHit(root, match, pt, p.Id);
        Need(!match.Current.IsPassword && match.Current.IsEnabled && !match.Current.IsOffscreen && match.Current.ProcessId == p.Id && Sha(Encoding.UTF8.GetBytes(match.Current.Name)) == hash, "NO_HIT");
        Guard(c, r);
        Hit(h, p, pt);
        ((InvokePattern)pattern).Invoke();
    }
    static AutomationElement PointTarget(AutomationElement root, int pid, Pt pt, string hash)
    {
        var condition = new AndCondition(new PropertyCondition(AutomationElement.ProcessIdProperty, pid),
              new PropertyCondition(AutomationElement.IsInvokePatternAvailableProperty, true),
              new PropertyCondition(AutomationElement.IsOffscreenProperty, false));
        AutomationElement match = null;
        foreach (AutomationElement a in root.FindAll(TreeScope.Descendants, condition))
        {
            var b = a.Current.BoundingRectangle;
            if (b.IsEmpty || !(pt.x >= b.Left && pt.x < b.Right && pt.y >= b.Top && pt.y < b.Bottom))
                continue;
            Need(match == null, "AMBIGUOUS");
            match = a;
        }
        Need(match != null, "NO_CONTROL");
        Need(match.Current.ProcessId == pid && match.Current.IsEnabled && !match.Current.IsOffscreen && !match.Current.IsPassword, "DISABLED");
        Need(hash == "" || Sha(Encoding.UTF8.GetBytes(match.Current.Name)) == hash, "NO_HIT");
        var at = match;
        for (int depth = 0; at != null && depth < 80; depth++, at = TreeWalker.RawViewWalker.GetParent(at))
        {
            if (Automation.Compare(at, root))
                return match;
            Need(at.Current.ProcessId == pid, "OWNER");
        }
        throw new InvalidOperationException("OWNER");
    }
    static object Shot(Choice c, Rect r, string publicKey, int limit)
    {
        var h = c.handle;
        var p = c.process;
        Need((long)r.r * r.b <= 16000000, "SIZE");
        using (var b = new Bitmap(r.r, r.b, PixelFormat.Format24bppRgb))
        {
            using (var g = Graphics.FromImage(b))
            {
                var dc = g.GetHdc();
                try
                {
                    Need(PrintWindow(h, dc, 3), "PRINT");
                }
                finally { g.ReleaseHdc(dc); }
            }
            Guard(c, r);
            bool changed = false;
            int first = b.GetPixel(0, 0).ToArgb();
            for (int y = 0; !changed && y < r.b; y += Math.Max(1, r.b / 64))
                for (int x = 0; x < r.r; x += Math.Max(1, r.r / 64))
                    if (b.GetPixel(x, y).ToArgb() != first)
                    {
                        changed = true;
                        break;
                    }
            Need(changed, "BLANK");
            int width = limit > 0 ? Math.Min(limit, r.r) : r.r;
            int height = Math.Max(1, (int)Math.Round(r.b * (double)width / r.r));
            using (var scaled = width == r.r ? null : new Bitmap(b, width, height))
            using (var ms = new MemoryStream())
            using (var aes = Aes.Create())
            using (var rsa = new RSACryptoServiceProvider())
            {
                (scaled ?? b).Save(ms, ImageFormat.Png);
                var data = ms.ToArray();
                Need(data.Length <= 12 * 1024 * 1024, "IMAGE_TOO_LARGE");
                aes.GenerateKey();
                aes.GenerateIV();
                var wrapped = new byte[80];
                Array.Copy(aes.Key, wrapped, 32);
                Array.Copy(aes.IV, 0, wrapped, 32, 16);
                using (var sha = SHA256.Create())
                    Array.Copy(sha.ComputeHash(data), 0, wrapped, 48, 32);
                rsa.PersistKeyInCsp = false;
                rsa.ImportParameters(new RSAParameters { Modulus = Convert.FromBase64String(publicKey), Exponent = new byte[] { 1, 0, 1 } });
                using (var enc = aes.CreateEncryptor())
                {
                    var bytes = enc.TransformFinalBlock(data, 0, data.Length);
                    return new
                    {
                        pid = p.Id,
                        hwnd = Handle(h),
                        stamp = Stamp(p),
                        width = width,
                        height = height,
                        clientWidth = r.r,
                        clientHeight = r.b,
                        envelope = Convert.ToBase64String(rsa.Encrypt(wrapped, true)),
                        image = Convert.ToBase64String(bytes)
                    };
                }
            }
        }
    }
    sealed class Choice
    {
        public Process process;
        public IntPtr handle;
        public string stamp, title;
        public override string ToString()
        {
            return title;
        }
    }
    sealed class Request
    {
        public string op { get; set; }
        public string key { get; set; }
        public string frame { get; set; }
        public int x { get; set; }
        public int y { get; set; }
        public int limit { get; set; }
    }
    static readonly Stopwatch clock = Stopwatch.StartNew();
    static volatile Choice selected;
    static volatile bool controls, closed;
    static long expires = 300000;
    static string frame;
    static Rect size;
    static long frameExpires;

    static void RequireSession()
    {
        RequirePhysical();
        Need(!closed && clock.ElapsedMilliseconds < expires, "NOT_SHARED");
    }
    static Rect Guard(Choice c, Rect expected)
    {
        RequireSession();
        Need(c != null && c == selected, "NOT_SHARED");
        Rect current = CheckWindow(c, true, expected);
        Need(c.handle == GetForegroundWindow(), "FOREGROUND_REQUIRED");
        return current;
    }
    static void ConsumeFrame(string id, long now)
    {
        Need(controls, "VIEW_ONLY");
        Need(frame != null && frame == id && now < frameExpires, "NEW_FRAME_REQUIRED");
        frame = null;
    }
    static object Dispatch(Request req)
    {
        var c = selected;
        if (req.op == "status")
        {
            RequireSession();
            if (c == null)
                return new
                {
                    ok = true,
                    state = "selecting"
                };
            var current = CheckWindow(c, false, new Rect());
            return new
            {
                ok = true,
                state = "sharing",
                controls = controls,
                window = Info(c.handle, c.process, current),
                remaining = Math.Max(0, (expires - clock.ElapsedMilliseconds) / 1000)
            };
        }
        Rect observed = Guard(c, new Rect());
        if (req.op == "shot")
        {
            frame = null;
            size = observed;
            var output = Shot(c, size, req.key, req.limit);
            Guard(c, size);
            frame = Guid.NewGuid().ToString("N");
            frameExpires = clock.ElapsedMilliseconds + 30000;
            return new
            {
                ok = true,
                frame = frame,
                shot = output
            };
        }
        ConsumeFrame(req.frame, clock.ElapsedMilliseconds);
        Need(observed.r == size.r && observed.b == size.b, "RESIZED");
        Need(!String.IsNullOrEmpty(req.key) && req.key.Length == 64 && req.key != Sha(new byte[0]), "BUTTON_NAME_REQUIRED");
        if (req.op == "invoke")
            Invoke(c, req.key, size);
        else if (req.op == "click")
            Click(c, req.x, req.y, size, req.key);
        else
            Need(false, "OP");
        return new
        {
            ok = true,
            op = req.op
        };
    }
    static void Pipe()
    {
        try
        {
            SetThreadDpiAwarenessContext(new IntPtr(-4));
            var json = new JavaScriptSerializer { MaxJsonLength = 20 * 1024 * 1024 };
            string line;
            while (!closed && (line = Console.ReadLine()) != null)
            {
                object result;
                try
                {
                    result = Dispatch(json.Deserialize<Request>(line));
                }
                catch (InvalidOperationException e)
                {
                    string reason = System.Text.RegularExpressions.Regex.IsMatch(e.Message, "^[A-Z_]{2,48}$") ? e.Message : "WINDOW_ERROR";
                    result = new
                    {
                        ok = false,
                        error = reason
                    };
                }
                catch (Exception) { result = new { ok = false, error = "WINDOW_ERROR" }; }
                Console.WriteLine(json.Serialize(result));
            }
        }
        finally { Environment.Exit(0); }
    }
    // This login panel has no pipe, no window inventory and no sharing timer.
    // A local click starts a fresh, separately confirmed selection.
    static void Standby()
    {
        Forms.Application.EnableVisualStyles();
        using (var form = new Forms.Form {
            Text = "Team Workers · 桌面助手", ClientSize = new Size(410, 138),
            StartPosition = Forms.FormStartPosition.CenterScreen,
            FormBorderStyle = Forms.FormBorderStyle.FixedDialog, MaximizeBox = false,
            AutoScaleMode = Forms.AutoScaleMode.Dpi, AutoScaleDimensions = new SizeF(96, 96)
        })
        {
            var info = new Forms.Label {
                Left = 18, Top = 18, Width = 376, Height = 56,
                Text = "桌面助手已就绪，当前未共享任何窗口。\n后台任务可独立运行。需要查看界面时，请选择测试窗口。"
            };
            var choose = new Forms.Button { Left = 157, Top = 86, Width = 137, Height = 32, Text = "选择测试窗口" };
            var close = new Forms.Button { Left = 304, Top = 86, Width = 87, Height = 32, Text = "关闭" };
            choose.Click += delegate {
                try { RequirePhysical(); form.DialogResult = Forms.DialogResult.OK; }
                catch (InvalidOperationException) { info.Text = "请先解锁当前桌面。"; }
            };
            close.Click += delegate { form.Close(); };
            form.Controls.AddRange(new Forms.Control[] { info, choose, close });
            if (form.ShowDialog() == Forms.DialogResult.OK)
                Console.WriteLine("select");
        }
    }

    [STAThread]
    static void Main(string[] args)
    {
        try
        {
            session = Process.GetCurrentProcess().SessionId;
            if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                return;
            if (args.Length == 1 && args[0] == "--standby")
            {
                if (session > 0 && Environment.UserInteractive)
                    Standby();
                return;
            }
            if (args.Length == 1 && args[0] == "--probe")
            {
                var state = LockState();
                Console.WriteLine(state == "unlocked" && Active() ? "idle" : state == "locked" ? "locked" : "unavailable");
                return;
            }
            RequirePhysical();
            SetThreadDpiAwarenessContext(new IntPtr(-4));
            Forms.Application.EnableVisualStyles();
            var form = new Forms.Form
            {
                Text = args.Length == 2 && args[0] == "--device"
                    ? "Team Workers · WinDesk · " + args[1] : "Team Workers · WinDesk",
                TopMost = true,
                MinimizeBox = false,
                MaximizeBox = false,
                FormBorderStyle = Forms.FormBorderStyle.FixedDialog,
                AutoScaleMode = Forms.AutoScaleMode.Dpi,
                AutoScaleDimensions = new SizeF(96, 96),
                ClientSize = new Size(470, 280)
            };
            var note = new Forms.Label
            {
                Left = 14,
                Top = 12,
                Width = 440,
                Height = 40,
                Text = "仅向本设备所属账号共享所选测试窗口，最长 5 分钟。\n共享期间该账号可获取前台窗口的图像，请避开隐私内容。"
            };
            var list = new Forms.ListBox { Left = 14, Top = 55, Width = 440, Height = 130 };
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.SessionId != session || p.Id == Process.GetCurrentProcess().Id)
                        continue;
                    var h = p.MainWindowHandle;
                    if (h == IntPtr.Zero || !Visible(h) || IsIconic(h) || Owner(h) != p.Id)
                        continue;
                    list.Items.Add(new Choice { process = p, handle = h, stamp = Stamp(p), title = p.ProcessName + " · " + p.MainWindowTitle });
                }
                catch (Exception) { continue; }
            }
            list.SelectedIndex = -1;
            var allow = new Forms.CheckBox { Left = 14, Top = 185, Width = 440, Text = "允许操作前台窗口中的具名按钮（包括移动鼠标并单击）" };
            var start = new Forms.Button { Left = 14, Top = 225, Width = 200, Height = 36, Text = "共享所选窗口", Enabled = false };
            var stop = new Forms.Button { Left = 250, Top = 225, Width = 204, Height = 36, Text = "取消" };
            form.Controls.AddRange(new Forms.Control[] { note, list, allow, start, stop });
            list.SelectedIndexChanged += delegate
            {
                start.Enabled = list.SelectedIndex >= 0;
            };
            start.Click += delegate
            {
                var choice = list.SelectedItem as Choice;
                if (choice == null)
                    return;
                controls = allow.Checked;
                expires = clock.ElapsedMilliseconds + 300000;
                selected = choice;
                list.Visible = allow.Visible = start.Visible = false;
                stop.Text = "停止共享";
                stop.Top = note.Bottom + 8;
                form.ClientSize = new Size(form.ClientSize.Width, stop.Bottom + 12);
                note.Text = "已共享。请将所选测试窗口切到前台。";
            };
            stop.Click += delegate
            {
                form.Close();
            };
            form.FormClosing += delegate
            {
                closed = true;
            };
            var timer = new Forms.Timer { Interval = 500 };
            timer.Tick += delegate
            {
                try
                {
                    RequirePhysical();
                    long left = expires - clock.ElapsedMilliseconds;
                    if (left <= 0 || form.WindowState == Forms.FormWindowState.Minimized)
                    {
                        form.Close();
                        return;
                    }
                    var c = selected;
                    if (c == null)
                        return;
                    CheckWindow(c, false, new Rect());
                    note.Text = (controls ? "可点击按钮" : "仅查看") + " · " + left / 1000 + " 秒 · " +
                      (c.handle == GetForegroundWindow() ? "共享中" : "请切换至目标窗口") + "\n" + c.title;
                }
                catch (Exception) { form.Close(); }
            };
            timer.Start();
            var worker = new Thread(Pipe) { IsBackground = true };
            worker.Start();
            Forms.Application.Run(form);
        }
        catch (Exception) { Environment.Exit(1); }
    }
}
