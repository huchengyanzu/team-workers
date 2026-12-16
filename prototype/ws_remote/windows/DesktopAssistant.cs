// Adapted from WinDesk v3 for attended application testing.
using Forms = System.Windows.Forms;
using System.Security.Principal;
using System;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Threading;

internal static partial class DesktopAssistant
{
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
            if (args.Length == 1 && args[0] == "--runtime-version")
            {
                Console.WriteLine(Environment.Version);
                return;
            }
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
                    ? "Team Workers · 桌面助手 · " + args[1] : "Team Workers · 桌面助手",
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
