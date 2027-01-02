// SPDX-License-Identifier: GPL-2.0-or-later
// In-guest .NET probe for the Chrix WHP runtime test image.
// Compiled offline with the SDK's csc against the local ref pack and run as a
// framework-dependent app on the real installed Microsoft.NETCore.App 11.x
// runtime (see RuntimeProbe.runtimeconfig.json).
#nullable enable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

internal static class Program
{
    private static int Main(string[] args)
    {
        try
        {
            return Run(args).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            string message = ex.GetType().Name + ":" + ex.Message.Replace('\r', ' ').Replace('\n', ' ');
            Console.WriteLine("RT_ERROR=dotnet:" + message);
            return 1;
        }
    }

    private static string? Option(string[] args, string name)
    {
        for (int i = 0; i + 1 < args.Length; i += 2)
        {
            if (args[i] == name) return args[i + 1];
        }
        return null;
    }

    private static async Task<int> Run(string[] args)
    {
        string? portText = Option(args, "--port");
        string? guest = Option(args, "--guest");
        string? token = Option(args, "--token");
        string? nonce = Option(args, "--nonce");
        if (portText is null || guest is null || token is null || nonce is null ||
            !int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
            port < 1 || port > 65535)
        {
            Console.WriteLine("RT_ERROR=dotnet:usage");
            return 2;
        }

        string baseUrl = "http://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture);
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };

        using HttpResponseMessage healthResp = await http.GetAsync(baseUrl + "/healthz");
        string healthText = await healthResp.Content.ReadAsStringAsync();
        if (!healthResp.IsSuccessStatusCode)
        {
            Console.WriteLine("RT_ERROR=dotnet:healthz-status-" + (int)healthResp.StatusCode);
            return 1;
        }

        var bad = new List<string>();
        using (JsonDocument doc = JsonDocument.Parse(healthText))
        {
            JsonElement root = doc.RootElement;
            if (!root.TryGetProperty("ok", out JsonElement ok) || ok.ValueKind != JsonValueKind.True) bad.Add("ok");
            if (Str(root, "service") != "rt-http") bad.Add("service");
            if (Str(root, "guest") != guest) bad.Add("guest");
            if (Str(root, "token") != token) bad.Add("token");
            if (Str(root, "nonce") != nonce) bad.Add("nonce");
            if (!root.TryGetProperty("port", out JsonElement p) || p.ValueKind != JsonValueKind.Number || p.GetInt32() != port) bad.Add("port");
            if (Str(root, "addr") != "127.0.0.1") bad.Add("addr");
        }
        if (bad.Count > 0)
        {
            Console.WriteLine("RT_ERROR=dotnet:health-" + string.Join(",", bad));
            return 1;
        }

        var fact = new Dictionary<string, object?>
        {
            ["component"] = "dotnet",
            ["guest"] = guest,
            ["token"] = token,
            ["nonce"] = nonce,
            ["runtime"] = Environment.Version.ToString(),
            ["framework"] = RuntimeInformation.FrameworkDescription,
            ["osArchitecture"] = RuntimeInformation.OSArchitecture.ToString(),
            ["processArchitecture"] = RuntimeInformation.ProcessArchitecture.ToString(),
            ["procCount"] = Environment.ProcessorCount,
            ["invariantCulture"] = CultureInfo.CurrentCulture.Name.Length == 0,
            ["pid"] = Environment.ProcessId,
            ["httpStatus"] = 200,
        };
        string body = JsonSerializer.Serialize(fact);

        using var content = new StringContent(body, Encoding.UTF8, "application/json");
        using HttpResponseMessage post = await http.PostAsync(baseUrl + "/fact/dotnet", content);
        string replyText = await post.Content.ReadAsStringAsync();
        bool accepted = false;
        string replyGuest = "";
        try
        {
            using JsonDocument reply = JsonDocument.Parse(replyText);
            accepted = reply.RootElement.TryGetProperty("accepted", out JsonElement a) && a.ValueKind == JsonValueKind.True;
            replyGuest = Str(reply.RootElement, "guest") ?? "";
        }
        catch (JsonException)
        {
            accepted = false;
        }
        if (!post.IsSuccessStatusCode || !accepted || replyGuest != guest)
        {
            Console.WriteLine("RT_ERROR=dotnet:post-" + (int)post.StatusCode);
            return 1;
        }

        if (Environment.ProcessorCount < 1 || string.IsNullOrEmpty(Environment.Version.ToString()))
        {
            Console.WriteLine("RT_ERROR=dotnet:fact");
            return 1;
        }

        Console.WriteLine("RT_PROBE=" + body);
        return 0;
    }

    private static string? Str(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }
}
