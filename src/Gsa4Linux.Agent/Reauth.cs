using System.Collections.Concurrent;
using System.Diagnostics;
using Gsa4Linux.Core;

namespace Gsa4Linux.Agent;

/// <summary>
/// Forced Entra re-authentication for Conditional Access "sign-in frequency" policies.
///
/// himmelblau's broker satisfies <c>acquireTokenInteractively</c> with the Hello PIN, which only
/// unseals the cached PRT — the refresh token keeps its original issue time, so a policy that
/// demands a recent sign-in (e.g. "every time", AADSTS70043) keeps refusing the token. The fix is a
/// full online sign-in (password + MFA), which himmelblau exposes as
/// <c>aad-tool auth-test --force-reauth</c>. We hold the same conversation with the daemon using
/// desktop dialogs (<see cref="HimmelblauAuth"/>), and fall back to running that tool in a terminal
/// for the steps the dialogs cannot do. The caller then retries the silent acquisition.
/// </summary>
public static class Reauth
{
    // One sign-in window at a time, however many flows are waiting on it.
    private static readonly SemaphoreSlim Gate = new(1, 1);
    // A completed sign-in is fresh enough for requests that queued behind it.
    private static readonly TimeSpan Fresh = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(170);
    private static DateTime _lastSuccessUtc = DateTime.MinValue;

    // Scopes the Hello PIN could not satisfy: skip the pointless PIN prompt for them next time.
    private static readonly ConcurrentDictionary<string, bool> PinInsufficient = new();

    public static bool PinKnownInsufficient(string scope) => PinInsufficient.ContainsKey(scope);
    public static void MarkPinInsufficient(string scope) => PinInsufficient[scope] = true;

    /// <summary>Run a full re-authentication. Returns true once a fresh sign-in is in place.</summary>
    public static async Task<bool> ForceAsync(ILog log)
    {
        await Gate.WaitAsync();
        try
        {
            if (DateTime.UtcNow - _lastSuccessUtc < Fresh) return true;

            var account = Broker.GetAccounts().FirstOrDefault();
            string? upn = account.ValueKind == System.Text.Json.JsonValueKind.Object &&
                          account.TryGetProperty("username", out var u) ? u.GetString() : null;
            if (string.IsNullOrEmpty(upn))
            {
                log.Warn("forced re-authentication: no himmelblau account to sign in");
                return false;
            }

            // Desktop dialogs first; the terminal covers whatever they cannot do.
            if (HimmelblauAuth.Available)
            {
                ReauthResult result;
                try
                {
                    log.Info($"forced re-authentication for {upn}: showing sign-in dialogs");
                    using var cts = new CancellationTokenSource(Limit);
                    result = await new HimmelblauAuth(log).RunAsync(upn, cts.Token);
                }
                catch (Exception e)
                {
                    log.Warn($"sign-in dialogs failed ({e.Message}); falling back to the terminal");
                    result = ReauthResult.Unsupported;
                }
                if (result == ReauthResult.Success)
                {
                    _lastSuccessUtc = DateTime.UtcNow;
                    log.Info("forced re-authentication succeeded");
                    return true;
                }
                if (result == ReauthResult.Failed)
                {
                    log.Warn("forced re-authentication was cancelled or denied");
                    return false;
                }
            }

            var terminal = FindTerminal();
            if (terminal == null)
            {
                log.Warn("forced re-authentication: no terminal emulator found (set GSA4LINUX_TERMINAL)");
                return false;
            }

            string runtimeDir = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR") ?? Path.GetTempPath();
            string resultFile = Path.Combine(runtimeDir, $"gsa4linux-reauth-{Guid.NewGuid():N}");

            // The UPN and result path are passed as positional arguments, never spliced into the script.
            const string script =
                "echo 'Global Secure Access: this resource requires a fresh sign-in.'; echo; " +
                "aad-tool auth-test --force-reauth -D \"$1\"; rc=$?; echo \"$rc\" > \"$2\"; " +
                "[ \"$rc\" -eq 0 ] || { echo; echo 'Sign-in failed. Closing in 8 seconds.'; sleep 8; }";

            var psi = new ProcessStartInfo(terminal[0]) { UseShellExecute = false };
            foreach (var a in terminal.Skip(1)) psi.ArgumentList.Add(a);
            psi.ArgumentList.Add("sh");
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add(script);
            psi.ArgumentList.Add("gsa4linux-reauth");
            psi.ArgumentList.Add(upn);
            psi.ArgumentList.Add(resultFile);

            log.Info($"forced re-authentication for {upn}: opening {terminal[0]}");
            using var proc = Process.Start(psi);
            if (proc == null)
            {
                log.Warn("forced re-authentication: could not start the terminal");
                return false;
            }

            // Some launchers return immediately, so wait on the result file, not the process.
            var deadline = DateTime.UtcNow + Limit;
            try
            {
                while (DateTime.UtcNow < deadline)
                {
                    if (File.Exists(resultFile))
                    {
                        string rc = (await File.ReadAllTextAsync(resultFile)).Trim();
                        if (rc.Length == 0) { await Task.Delay(200); continue; }
                        if (rc == "0")
                        {
                            _lastSuccessUtc = DateTime.UtcNow;
                            log.Info("forced re-authentication succeeded");
                            return true;
                        }
                        log.Warn($"forced re-authentication failed (aad-tool exit {rc})");
                        return false;
                    }
                    if (proc.HasExited && proc.ExitCode != 0)
                    {
                        log.Warn($"forced re-authentication: terminal exited with {proc.ExitCode}");
                        return false;
                    }
                    await Task.Delay(500);
                }
                log.Warn("forced re-authentication timed out");
                return false;
            }
            finally
            {
                try { File.Delete(resultFile); } catch { /* best effort */ }
            }
        }
        catch (Exception e)
        {
            log.Warn($"forced re-authentication error: {e.Message}");
            return false;
        }
        finally { Gate.Release(); }
    }

    /// <summary>The command prefix that runs a program in a new terminal window.</summary>
    private static string[]? FindTerminal()
    {
        var custom = Environment.GetEnvironmentVariable("GSA4LINUX_TERMINAL");
        if (!string.IsNullOrWhiteSpace(custom))
        {
            var parts = custom.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (OnPath(parts[0])) return parts;
        }

        string[][] candidates =
        [
            ["xdg-terminal-exec"],
            ["kitty"],
            ["foot"],
            ["alacritty", "-e"],
            ["ghostty", "-e"],
            ["gnome-terminal", "--wait", "--"],
            ["konsole", "-e"],
            ["x-terminal-emulator", "-e"],
        ];
        return candidates.FirstOrDefault(c => OnPath(c[0]));
    }

    private static bool OnPath(string exe)
    {
        if (exe.Contains('/')) return File.Exists(exe);
        var path = Environment.GetEnvironmentVariable("PATH") ?? "";
        return path.Split(':', StringSplitOptions.RemoveEmptyEntries)
                   .Any(dir => File.Exists(Path.Combine(dir, exe)));
    }
}
