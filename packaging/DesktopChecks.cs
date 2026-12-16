// Compile with the helper and /main:DesktopChecks. No desktop or network access.
using System;
using System.Runtime.InteropServices;

internal static partial class DesktopAssistant
{
    static void Refused(string id, long now, string expected)
    {
        try { ConsumeFrame(id, now); }
        catch (InvalidOperationException e)
        {
            if (e.Message == expected) return;
            throw;
        }
        throw new Exception("Expected " + expected);
    }

    internal static void CheckOffline()
    {
        Need(Environment.Version.Major == 10, "runtime");
        Need(ParseRequest("{\"op\":\"status\"}").op == "status", "status");
        var sample = ParseRequest("{\"op\":\"click\",\"x\":12,\"y\":31,\"key\":\"abc\",\"frame\":\"a\"}");
        Need(sample.x == 12 && sample.y == 31 && sample.key == "abc", "wire format");
        foreach (var bad in new[] { "null", "{}", "{\"op\":\"exec\"}", "{\"op\":\"status\",\"extra\":1}" })
        {
            try { ParseRequest(bad); }
            catch (System.Text.Json.JsonException) { continue; }
            throw new Exception("Unexpected input accepted");
        }
        frame = "example";
        frameExpires = 30000;
        Refused(frame, 1000, "VIEW_ONLY");
        controls = true;
        Refused("other", 1000, "NEW_FRAME_REQUIRED");
        Refused(frame, 30000, "NEW_FRAME_REQUIRED");
        ConsumeFrame("example", 29999);
        Refused("example", 29999, "NEW_FRAME_REQUIRED");

        var header = Marshal.AllocHGlobal(20);
        try
        {
            Marshal.WriteInt32(header, 0, 1);
            Marshal.WriteInt32(header, 8, 42);
            Marshal.WriteInt32(header, 12, 0);
            var os = new Version(10, 0);
            foreach (int flag in new[] { -1, 0, 1, 2 })
            {
                Marshal.WriteInt32(header, 16, flag);
                var expected = flag == 1 ? "unlocked" : flag == 0 ? "locked" : "unknown";
                Need(ReadLockState(header, 20, 42, os) == expected, "lock state");
                Need(ReadLockState(header, 20, 0, os) == "unknown", "service");
                Need(ReadLockState(header, 20, 43, os) == "unknown", "wrong session");
                Need(ReadLockState(header, 19, 42, os) == "unknown", "short header");
            }
            Marshal.WriteInt32(header, 16, 1);
            Marshal.WriteInt32(header, 12, 4);
            Need(ReadLockState(header, 20, 42, os) == "unknown", "disconnected");
        }
        finally { Marshal.FreeHGlobal(header); }
    }
}

internal class DesktopChecks
{
    public static void Main()
    {
        DesktopAssistant.CheckOffline();
        Console.WriteLine("PASS DesktopAssistant lock states, read-only, mismatched, expired and consumed frames");
    }
}
