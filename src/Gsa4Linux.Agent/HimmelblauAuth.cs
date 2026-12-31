using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Gsa4Linux.Core;

namespace Gsa4Linux.Agent;

public enum ReauthResult
{
    Success,
    /// <summary>The user cancelled or Entra refused the sign-in.</summary>
    Failed,
    /// <summary>The sign-in needs a step these dialogs cannot do (security key, PIN setup, …).</summary>
    Unsupported,
}

/// <summary>
/// Drives a forced himmelblau sign-in over the daemon's PAM socket, the same conversation
/// <c>aad-tool auth-test --force-reauth</c> has, but with desktop dialogs (zenity) instead of a
/// terminal. Messages are serde's externally-tagged JSON, one request and one reply at a time on a
/// single connection.
///
/// This is himmelblau's internal protocol, so anything unexpected is reported as
/// <see cref="ReauthResult.Unsupported"/> and the caller falls back to the terminal.
/// </summary>
public sealed class HimmelblauAuth(ILog log)
{
    private const string SocketPath = "/var/run/himmelblaud/socket";
    private const string Service = "gsa4linux";
    private const string Title = "Global Secure Access";
    private static readonly TimeSpan ReplyTimeout = TimeSpan.FromSeconds(60);

    public static bool Available => File.Exists("/usr/bin/zenity") && File.Exists(SocketPath);

    public async Task<ReauthResult> RunAsync(string upn, CancellationToken ct)
    {
        using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await sock.ConnectAsync(new UnixEndPoint(SocketPath), ct);

        Process? waiting = null;
        try
        {
            // PamAuthenticateInit(account, service, no_hello_pin, force_reauth)
            JsonNode request = new JsonObject
            {
                ["PamAuthenticateInit"] = new JsonArray(upn, Service, false, true),
            };
            int pollAttempt = -1;
            int pollInterval = 2;

            while (true)
            {
                var reply = await CallAsync(sock, request, ct);
                var (kind, body) = Unwrap(reply);

                if (kind != "MFAPollWait") { Close(ref waiting); }

                switch (kind)
                {
                    case "Success":
                        return ReauthResult.Success;

                    case "Password":
                    {
                        string text = Join(Str(body, "long_prompt"), Str(body, "prompt") ?? "Password:");
                        var cred = await PromptAsync($"Sign in as {upn}\n\n{text}", hidden: true, ct);
                        if (cred == null) return ReauthResult.Failed;
                        request = Step("Password", new JsonObject { ["cred"] = cred });
                        break;
                    }

                    case "Input":
                    {
                        if (body?["enrollment"] is not null) return ReauthResult.Unsupported;
                        bool echo = body?["echo_on"]?.GetValue<bool>() ?? false;
                        var cred = await PromptAsync(Str(body, "msg") ?? "Code:", hidden: !echo, ct);
                        if (cred == null) return ReauthResult.Failed;
                        request = Step("Input", new JsonObject { ["cred"] = cred });
                        break;
                    }

                    case "Pin":
                    {
                        var cred = await PromptAsync("Enter your Hello PIN for this device.", hidden: true, ct);
                        if (string.IsNullOrEmpty(cred)) return ReauthResult.Failed;
                        request = Step("Pin", new JsonObject { ["cred"] = cred });
                        break;
                    }

                    case "MFAPoll":
                    {
                        if (body?["enrollment"] is not null) return ReauthResult.Unsupported;
                        if (pollAttempt >= 0) return ReauthResult.Unsupported; // concurrent poll: protocol drift
                        pollInterval = Math.Clamp(body?["polling_interval"]?.GetValue<int>() ?? 2, 1, 30);
                        string msg = Str(body, "msg") ?? "";
                        waiting = ShowWaiting(msg.Trim().Length > 0 ? msg : "Approve the sign-in request on your device.");
                        pollAttempt = 0;
                        if (!await WaitOrCancelledAsync(waiting, pollInterval, ct)) return ReauthResult.Failed;
                        request = Step("MFAPoll", new JsonObject { ["poll_attempt"] = pollAttempt });
                        break;
                    }

                    case "MFAPollWait":
                    {
                        pollAttempt = pollAttempt < 0 ? 0 : pollAttempt + 1;
                        if (!await WaitOrCancelledAsync(waiting, pollInterval, ct)) return ReauthResult.Failed;
                        request = Step("MFAPoll", new JsonObject { ["poll_attempt"] = pollAttempt });
                        break;
                    }

                    case "Denied":
                    case "InitDenied":
                    {
                        string msg = kind == "Denied" ? body?.GetValue<string>() ?? "" : Str(body, "msg") ?? "";
                        log.Warn($"sign-in denied: {msg}");
                        await ShowErrorAsync(msg.Trim().Length > 0 ? msg : "Sign-in was denied.", ct);
                        return ReauthResult.Failed;
                    }

                    case "Unknown":
                        log.Warn($"himmelblau does not know the account {upn}");
                        return ReauthResult.Failed;

                    default:
                        // Fido, WebAuthn, SetupPin, HelloTOTP, ChangePassword, BrowserSignIn, or
                        // something newer than this code: the terminal flow handles those.
                        log.Info($"sign-in step '{kind}' is not supported by the dialogs");
                        return ReauthResult.Unsupported;
                }

                if (kind is not ("MFAPoll" or "MFAPollWait")) pollAttempt = -1;
            }
        }
        finally { Close(ref waiting); }
    }

    private static JsonNode Step(string variant, JsonObject payload) =>
        new JsonObject { ["PamAuthenticateStep"] = new JsonObject { [variant] = payload } };

    /// <summary>
    /// A reply is <c>{"PamAuthenticateStepResponse": X}</c> where X is a unit variant (a bare
    /// string) or <c>{"Variant": body}</c>. Anything else ("Error", "NotAuthenticated", …) is
    /// returned under its own name and ends up in the unsupported branch.
    /// </summary>
    private static (string Kind, JsonNode? Body) Unwrap(JsonNode reply)
    {
        if (reply is JsonValue v && v.TryGetValue<string>(out var bare)) return ("!" + bare, null);
        if (reply is not JsonObject o || o["PamAuthenticateStepResponse"] is not { } inner) return ("!unexpected", null);
        if (inner is JsonValue iv && iv.TryGetValue<string>(out var unit)) return (unit, null);
        if (inner is JsonObject io && io.Count == 1)
        {
            var pair = io.First();
            return (pair.Key, pair.Value);
        }
        return ("!unexpected", null);
    }

    private static string? Str(JsonNode? body, string name) =>
        body is JsonObject o && o[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static string Join(string? first, string second) =>
        string.IsNullOrWhiteSpace(first) ? second : $"{first}\n\n{second}";

    /// <summary>Send one request and read until the accumulated bytes parse as one JSON value.</summary>
    private static async Task<JsonNode> CallAsync(Socket sock, JsonNode request, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(ReplyTimeout);

        await sock.SendAsync(Encoding.UTF8.GetBytes(request.ToJsonString()), SocketFlags.None, cts.Token);

        var data = new MemoryStream();
        var buf = new byte[8192];
        while (true)
        {
            int n = await sock.ReceiveAsync(buf, SocketFlags.None, cts.Token);
            if (n == 0) throw new IOException("himmelblaud closed the connection");
            data.Write(buf, 0, n);
            if (data.Length > 1 << 20) throw new IOException("oversized reply from himmelblaud");
            try
            {
                var node = JsonNode.Parse(data.GetBuffer().AsSpan(0, (int)data.Length));
                if (node != null) return node;
            }
            catch (JsonException) { /* incomplete, keep reading */ }
        }
    }

    // ---- dialogs -------------------------------------------------------------------------------

    /// <summary>Text from the daemon is shown as-is; drop the characters Pango would read as markup.</summary>
    private static string Plain(string s) => s.Replace("&", "+").Replace("<", "").Replace(">", "");

    private static ProcessStartInfo Zenity(params string[] args)
    {
        var psi = new ProcessStartInfo("/usr/bin/zenity")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        return psi;
    }

    /// <summary>Ask for one value. Returns null when the user cancels. The value only ever travels
    /// over zenity's stdout pipe, never an argument list.</summary>
    private static async Task<string?> PromptAsync(string text, bool hidden, CancellationToken ct)
    {
        var args = new List<string> { "--entry", "--title", Title, "--text", Plain(text), "--width", "420" };
        if (hidden) args.Add("--hide-text");
        using var p = Process.Start(Zenity([.. args])) ?? throw new IOException("could not start zenity");
        p.StandardInput.Close();
        _ = p.StandardError.ReadToEndAsync(ct);
        string output = await p.StandardOutput.ReadToEndAsync(ct);
        await p.WaitForExitAsync(ct);
        return p.ExitCode == 0 ? output.TrimEnd('\n', '\r') : null;
    }

    private static async Task ShowErrorAsync(string text, CancellationToken ct)
    {
        using var p = Process.Start(Zenity("--error", "--title", Title, "--text", Plain(text), "--width", "420"));
        if (p == null) return;
        p.StandardInput.Close();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(30));
        try { await p.WaitForExitAsync(limit.Token); }
        catch (OperationCanceledException) { try { p.Kill(); } catch { /* already gone */ } }
    }

    /// <summary>A pulsating "waiting for approval" window. It stays up while its stdin is open;
    /// the user's Cancel button ends the process, which the poll loop notices.</summary>
    private static Process? ShowWaiting(string text) =>
        Process.Start(Zenity("--progress", "--pulsate", "--title", Title,
                             "--text", Plain(text), "--width", "420"));

    /// <summary>Sleep one poll interval. False if the user closed the waiting window.</summary>
    private static async Task<bool> WaitOrCancelledAsync(Process? waiting, int seconds, CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromSeconds(seconds), ct);
        return waiting == null || !waiting.HasExited;
    }

    private static void Close(ref Process? p)
    {
        if (p == null) return;
        try { if (!p.HasExited) p.Kill(); } catch { /* already gone */ }
        p.Dispose();
        p = null;
    }
}
