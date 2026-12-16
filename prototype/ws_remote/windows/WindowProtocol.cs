using System;
using System.Text.Json;
using System.Text.Json.Serialization;

internal static partial class DesktopAssistant
{
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
    sealed class Request
    {
        public string op { get; set; }
        public string key { get; set; }
        public string frame { get; set; }
        public int x { get; set; }
        public int y { get; set; }
        public int limit { get; set; }
    }

    static Request ParseRequest(string line)
    {
        if (line.Length > 2048)
            throw new JsonException();
        var message = JsonSerializer.Deserialize<Request>(line);
        if (message?.op is not ("status" or "shot" or "invoke" or "click"))
            throw new JsonException();
        return message;
    }

    static void Pipe()
    {
        try
        {
            SetThreadDpiAwarenessContext(new IntPtr(-4));
            string line;
            while (!closed && (line = Console.ReadLine()) != null)
            {
                object result;
                try
                {
                    result = Dispatch(ParseRequest(line));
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
                Console.WriteLine(JsonSerializer.Serialize(result));
            }
        }
        finally { Environment.Exit(0); }
    }
}
