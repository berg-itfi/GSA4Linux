using System.Diagnostics;

namespace Gsa4Linux.Core;

/// <summary>TUN device, host routing and reversible /etc/resolv.conf override.</summary>
public static class NetCfg
{
    public const string TunName = "gsa0";
    public const string TunAddr = "192.0.0.8";   // RFC 7600 dummy
    public const int TunMtu = 1400;
    public const string ResolvBackup = "/run/gsa4linux/resolv.conf.pre";

    public static int Run(string file, params string[] args)
    {
        var psi = new ProcessStartInfo(file) { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        p.WaitForExit();
        return p.ExitCode;
    }

    private static void Must(string file, params string[] args)
    {
        if (Run(file, args) != 0)
            throw new IOException($"{file} {string.Join(' ', args)} failed");
    }

    public static int OpenTun()
    {
        int fd = Native.OpenTun(TunName);
        Must("ip", "link", "set", TunName, "mtu", TunMtu.ToString(), "up");
        Must("ip", "addr", "replace", TunAddr + "/32", "dev", TunName);
        try { File.WriteAllText($"/proc/sys/net/ipv4/conf/{TunName}/rp_filter", "0"); } catch { }
        return fd;
    }

    /// <summary>
    /// Lock a just-created unix socket to the session owner (GSA-001/GSA-002). With a known owner
    /// uid: chown to that uid and chmod 0600 so only that user (and root) can connect. Without one
    /// (ownerUid==0): fall back to 0666 and warn — the caller also logs the weaker posture.
    /// </summary>
    public static void SecureSocket(string path, uint ownerUid)
    {
        if (ownerUid != 0)
        {
            // chmod while we still own the file, then hand ownership to the session user. Doing it
            // in this order means a non-root daemon needs only CAP_CHOWN, not CAP_FOWNER.
            Run("chmod", "600", path);
            Run("chown", $"{ownerUid}:{ownerUid}", path);
        }
        else
        {
            Run("chmod", "666", path);
        }
    }

    public static void AddRoute(string cidr) => Must("ip", "route", "replace", cidr, "dev", TunName);
    public static void DelRoute(string cidr) => Run("ip", "route", "del", cidr, "dev", TunName);

    public static void CloseTun(int fd)
    {
        try { Native.CloseFd(fd); } catch { }
        Run("ip", "link", "delete", TunName);
    }

    // First line of the override we write, so we can tell our own file from the system's.
    private const string OverrideMarker = "# gsa4linux:";

    public static void SetSystemDns(string stubIp)
    {
        Directory.CreateDirectory("/run/gsa4linux");
        var target = SafeResolvTarget();
        SaveResolvBackup(target);

        var sb = new System.Text.StringBuilder();
        try
        {
            foreach (var line in File.ReadAllLines(ResolvBackup))
                if (line.StartsWith("search ") || line.StartsWith("domain "))
                    sb.AppendLine(line);
        }
        catch { }
        sb.AppendLine($"{OverrideMarker} previous content saved at {ResolvBackup}");
        sb.AppendLine($"nameserver {stubIp}");

        var tmp = target + ".gsa4linux.tmp";
        File.WriteAllText(tmp, sb.ToString());
        File.Move(tmp, target, overwrite: true);
    }

    /// <summary>
    /// Save the content of the file we are about to overwrite. /etc/resolv.conf is often a
    /// symlink (systemd-resolved, resolvconf), and we write through it to <paramref name="target"/>,
    /// so the backup must be that file's content: a copy of the symlink itself points somewhere
    /// else once it sits in /run/gsa4linux, and restoring it replaces the real file with a
    /// dangling link.
    /// </summary>
    private static void SaveResolvBackup(string target)
    {
        // A backup that is itself a symlink was left by a build that copied the link: discard it.
        if (new FileInfo(ResolvBackup).LinkTarget != null)
            try { File.Delete(ResolvBackup); } catch { }

        // Keep an existing backup: it predates our override.
        if (File.Exists(ResolvBackup)) return;

        string current;
        try { current = File.ReadAllText(target); }
        catch (IOException) { return; }   // no resolv.conf to preserve

        // After an unclean stop the file can still be ours; that is not something to restore.
        if (current.Contains(OverrideMarker)) return;
        File.WriteAllText(ResolvBackup, current);
    }

    /// <summary>
    /// Resolve /etc/resolv.conf's write target and refuse to follow a symlink that leaves the
    /// root-owned safe directories (GSA-015 hardening): a root write must not be redirected to an
    /// arbitrary path by a swapped symlink. Only /etc/** and /run/** targets are accepted.
    /// </summary>
    private static string SafeResolvTarget()
    {
        var target = ResolveSymlink("/etc/resolv.conf");
        var full = Path.GetFullPath(target);
        if (!(full.StartsWith("/etc/") || full.StartsWith("/run/")))
            throw new IOException($"refusing to write resolv.conf through a symlink to {full}");
        return full;
    }

    public static void RestoreSystemDns()
    {
        if (new FileInfo(ResolvBackup).LinkTarget != null)
        {
            // Unusable backup from a build that copied the symlink (see SaveResolvBackup).
            try { File.Delete(ResolvBackup); } catch { }
            return;
        }
        if (!File.Exists(ResolvBackup)) return;

        var target = SafeResolvTarget();
        var tmp = target + ".gsa4linux.tmp";
        File.Copy(ResolvBackup, tmp, overwrite: true);
        File.Move(tmp, target, overwrite: true);
        try { File.Delete(ResolvBackup); } catch { }
    }

    /// <summary>
    /// Upstream nameservers for the stub: the system's own resolvers, from the backup while our
    /// override is in place and from /etc/resolv.conf before that. Only the stub's own address is
    /// skipped (so it never recurses into itself); a local resolver such as systemd-resolved's
    /// 127.0.0.53 is a valid upstream and keeps the network's DNS and search domains working.
    /// </summary>
    public static List<string> ReadUpstreams()
    {
        string stub = DnsStub.ListenAddr.ToString();
        foreach (var path in new[] { ResolvBackup, "/etc/resolv.conf" })
        {
            var found = new List<string>();
            try
            {
                foreach (var line in File.ReadAllLines(path))
                {
                    var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2 && parts[0] == "nameserver" && parts[1] != stub)
                        found.Add(parts[1]);
                }
            }
            catch { continue; }
            if (found.Count > 0) return found;
        }
        return ["1.1.1.1", "9.9.9.9"];
    }

    private static string ResolveSymlink(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            return fi.LinkTarget is { } lt ? (Path.IsPathRooted(lt) ? lt : Path.Combine(Path.GetDirectoryName(path)!, lt)) : path;
        }
        catch { return path; }
    }
}
