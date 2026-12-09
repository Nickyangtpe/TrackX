using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using TrackX.Core.Diagnostics;
using TrackX.Core.ETW;
using TrackX.Core.Models;
using TrackX.Core.Native;
using TrackX.Core.Tracking;

namespace TrackX;

internal static class Program
{
    private static readonly ConcurrentDictionary<string, DateTime> LiveThrottle = new();

    static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        MonitorConfig config;
        try
        {
            config = ParseArguments(args);
        }
        catch (ArgumentException ex)
        {
            ConsoleHelper.Error(ex.Message);
            return 1;
        }

        if (config.ShowHelp)
        {
            PrintHelp();
            return 0;
        }

        if (config.ShowVersion)
        {
            Console.WriteLine("TrackX v2.2.0 (.NET 8 Windows Process Runtime Behavior Analysis Tool)");
            return 0;
        }

        if (config.ListProviders)
        {
            PrintProviders();
            return 0;
        }

        if (config.RunDiagnostics)
        {
            return RunDiagnosticsCommand();
        }

        if (!config.AttachPid.HasValue && string.IsNullOrWhiteSpace(config.ExePath))
        {
            PrintHelp();
            return 1;
        }

        if (!config.AttachPid.HasValue && !File.Exists(config.ExePath))
        {
            ConsoleHelper.Error($"Executable '{config.ExePath}' not found.");
            return 2;
        }

        bool isAdmin = WindowsNative.IsAdministrator();

        if (!isAdmin && !config.ElevatedAttempt)
        {
            bool shouldTryElevate = config.Mode == ExecutionMode.Admin ||
                                    (config.Mode == ExecutionMode.Auto && !config.NoElevate && !Console.IsInputRedirected);

            if (shouldTryElevate)
            {
                if (!config.Quiet)
                    ConsoleHelper.Info($"Attempting to acquire Administrator privileges (mode: {config.Mode.ToString().ToLowerInvariant()})...");

                if (TryRelaunchElevated(args, out int elevatedExitCode))
                    return elevatedExitCode;

                if (config.Mode == ExecutionMode.Admin)
                {
                    ConsoleHelper.Error("Administrator elevation was cancelled or failed. Cannot run in --mode admin.");
                    return 4;
                }

                if (!config.Quiet)
                    ConsoleHelper.Warn("Elevation declined or unavailable; falling back to StandardUser mode.");
            }
        }

        if (config.Mode == ExecutionMode.Admin && !isAdmin)
        {
            ConsoleHelper.Error("--mode admin requires Administrator privileges. Elevation failed.");
            return 4;
        }

        bool useAdminEtw = config.Mode == ExecutionMode.Admin || (config.Mode == ExecutionMode.Auto && isAdmin);

        if (!config.Quiet)
            ConsoleHelper.Header(config, useAdminEtw);

        if (!useAdminEtw && !config.Quiet)
            ConsoleHelper.Warn("Running in StandardUser (Non-Admin) Mode: Kernel ETW disabled; using Toolhelp32 process polling + IpHlpApi network polling.");

        await using var engine = new ProcessMonitorEngine(config);

        if (config.Verbose && !config.Quiet)
        {
            engine.Pipeline.LiveEvent += ev =>
            {
                string summary = BuildLiveSummary(ev);
                string key = $"{ev.ProcessId}|{ev.EventType}|{summary}";
                var now = DateTime.UtcNow;
                if (LiveThrottle.TryGetValue(key, out var last) && (now - last).TotalMilliseconds < 400)
                    return;
                LiveThrottle[key] = now;
                ConsoleHelper.LiveEvent($"{ev.EventType}({ev.ProcessId})", summary);
            };
        }

        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            if (!config.Quiet)
                ConsoleHelper.Info("Stopping monitor (Ctrl+C) and flushing buffers...");
            engine.RequestStop();
        };

        try
        {
            var report = await engine.RunAsync();
            if (!config.Quiet)
                PrintSummary(report, config);
            return 0;
        }
        catch (Exception ex)
        {
            ConsoleHelper.Error($"Fatal: {ex.Message}");
            return 3;
        }
    }

    internal static MonitorConfig ParseArguments(string[] args)
    {
        var config = new MonitorConfig();
        if (args.Length == 0)
        {
            config.ShowHelp = true;
            return config;
        }

        var positional = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            string raw = args[i];
            string arg = raw.ToLowerInvariant();

            if (raw == "--")
            {
                if (i + 1 < args.Length)
                    config.TargetArguments = string.Join(" ", args[(i + 1)..]);
                break;
            }

            switch (arg)
            {
                case "-h":
                case "--help":
                    config.ShowHelp = true;
                    return config;
                case "--version":
                    config.ShowVersion = true;
                    return config;
                case "--diagnostics":
                    config.RunDiagnostics = true;
                    return config;
                case "--list-providers":
                    config.ListProviders = true;
                    return config;
                case "-v":
                case "--verbose":
                    config.Verbose = true;
                    break;
                case "-q":
                case "--quiet":
                    config.Quiet = true;
                    break;
                case "--admin":
                    config.RunAsAdmin = true;
                    break;
                case "--no-elevate":
                    config.NoElevate = true;
                    break;
                case "--elevated-attempt":
                    config.ElevatedAttempt = true;
                    break;
                case "--cwd":
                    string cwd = RequireValue(args, ref i, raw);
                    if (Directory.Exists(cwd))
                        Environment.CurrentDirectory = cwd;
                    break;
                case "--no-filter":
                    config.EnableFilter = false;
                    config.FilterLevel = FilterLevel.None;
                    config.CoalesceEvents = false;
                    break;
                case "--no-coalesce":
                    config.CoalesceEvents = false;
                    break;
                case "--no-events":
                    config.IncludeEventsInReport = false;
                    break;
                case "--filter-level":
                    string flVal = RequireValue(args, ref i, raw).ToLowerInvariant();
                    config.FilterLevel = flVal switch
                    {
                        "none" => FilterLevel.None,
                        "standard" => FilterLevel.Standard,
                        "strict" => FilterLevel.Strict,
                        "high-signal" => FilterLevel.Strict,
                        _ => throw new ArgumentException($"Invalid --filter-level '{flVal}'. Use 'none', 'standard', or 'strict'.")
                    };
                    config.EnableFilter = config.FilterLevel != FilterLevel.None;
                    break;
                case "--high-signal":
                    config.EnableFilter = true;
                    config.FilterLevel = FilterLevel.Strict;
                    break;
                case "--only":
                    config.ApplyOnlyCategories(RequireValue(args, ref i, raw).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--no-process":
                    config.EnableProcess = false;
                    break;
                case "--no-filesystem":
                    config.EnableFileSystem = false;
                    break;
                case "--no-registry":
                    config.EnableRegistry = false;
                    break;
                case "--no-network":
                    config.EnableNetwork = false;
                    break;
                case "--no-threads":
                    config.EnableThreads = false;
                    break;
                case "--no-modules":
                    config.EnableModules = false;
                    break;
                case "--exclude-path":
                    config.ExcludePaths.AddRange(RequireValue(args, ref i, raw).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--include-path":
                    config.IncludePaths.AddRange(RequireValue(args, ref i, raw).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--exclude-event":
                    config.ExcludeEvents.AddRange(RequireValue(args, ref i, raw).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--exclude-process":
                    config.ExcludeProcesses.AddRange(RequireValue(args, ref i, raw).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--paranoid":
                    config.ApplyParanoidDefaults();
                    break;
                case "--all":
                    config.EnableAllCategories();
                    break;
                case "--alpc":
                    config.EnableAlpc = true;
                    break;
                case "--mapview":
                    config.EnableMapView = true;
                    break;
                case "--network":
                    config.EnableNetwork = true;
                    break;
                case "--filesystem":
                    config.EnableFileSystem = true;
                    break;
                case "--registry":
                    config.EnableRegistry = true;
                    break;
                case "--process":
                    config.EnableProcess = true;
                    break;
                case "--memory":
                    config.EnableMemory = true;
                    break;
                case "--security":
                    config.EnableSecurity = true;
                    break;
                case "--powershell":
                    config.EnablePowerShell = true;
                    break;
                case "--services":
                    config.EnableServices = true;
                    break;
                case "--threads":
                    config.EnableThreads = true;
                    break;
                case "--modules":
                    config.EnableModules = true;
                    break;
                case "--flush-dns":
                    config.FlushDnsOnStart = true;
                    break;
                case "-o":
                case "--output":
                    config.OutputFile = RequireValue(args, ref i, raw);
                    break;
                case "-a":
                case "--artifacts":
                    config.ArtifactZipPath = RequireValue(args, ref i, raw);
                    break;
                case "--format":
                    string fmt = RequireValue(args, ref i, raw).ToLowerInvariant();
                    if (fmt != "json")
                        throw new ArgumentException($"Unsupported format '{fmt}'. Only 'json' is supported.");
                    config.OutputFormat = fmt;
                    break;
                case "--pid":
                    if (!int.TryParse(RequireValue(args, ref i, raw), out int pid) || pid <= 0)
                        throw new ArgumentException("Invalid --pid value.");
                    config.AttachPid = pid;
                    break;
                case "--duration":
                    if (!int.TryParse(RequireValue(args, ref i, raw), out int sec) || sec <= 0)
                        throw new ArgumentException("Invalid --duration value.");
                    config.DurationSeconds = sec;
                    break;
                case "--buffer-mb":
                    if (!int.TryParse(RequireValue(args, ref i, raw), out int mb) || mb < 4 || mb > 1024)
                        throw new ArgumentException("Invalid --buffer-mb value (must be 4..1024).");
                    config.EtwBufferSizeMb = mb;
                    break;
                case "--args":
                    config.TargetArguments = RequireValue(args, ref i, raw);
                    break;
                case "--mode":
                    string modeVal = RequireValue(args, ref i, raw).ToLowerInvariant();
                    config.Mode = modeVal switch
                    {
                        "auto" => ExecutionMode.Auto,
                        "admin" => ExecutionMode.Admin,
                        "user" => ExecutionMode.User,
                        _ => throw new ArgumentException($"Invalid --mode '{modeVal}'. Use 'auto', 'admin', or 'user'.")
                    };
                    break;
                default:
                    if (raw.StartsWith("-"))
                        throw new ArgumentException($"Unknown option: {raw}");
                    positional.Add(raw);
                    break;
            }
        }

        if (positional.Count > 0)
        {
            config.ExePath = positional[0];
            if (positional.Count > 1 && string.IsNullOrEmpty(config.TargetArguments))
                config.TargetArguments = string.Join(" ", positional.Skip(1));
        }

        return config;
    }

    private static string RequireValue(string[] args, ref int index, string flag)
    {
        if (index + 1 >= args.Length)
            throw new ArgumentException($"Option '{flag}' requires a value.");
        return args[++index];
    }

    private static bool TryRelaunchElevated(string[] originalArgs, out int exitCode)
    {
        exitCode = 1;
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exePath))
                return false;

            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                WorkingDirectory = Environment.CurrentDirectory,
                UseShellExecute = true,
                Verb = "runas"
            };

            // Note: If running via `dotnet run` (ProcessPath is dotnet.exe), this elevates dotnet.exe;
            // when running published TrackX.exe, it elevates TrackX.exe directly.
            psi.ArgumentList.Add("--elevated-attempt");
            psi.ArgumentList.Add("--cwd");
            psi.ArgumentList.Add(Environment.CurrentDirectory);

            foreach (var a in originalArgs)
                psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc == null)
                return false;

            proc.WaitForExit();
            exitCode = proc.ExitCode;
            return true;
        }
        catch (Win32Exception)
        {
            // User declined UAC (1223) or elevation failed
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static int RunDiagnosticsCommand()
    {
        Console.WriteLine("TrackX System Diagnostics");
        Console.WriteLine(new string('=', 60));
        var checks = SystemDiagnostics.RunChecks();
        bool allCriticalOk = true;
        foreach (var c in checks)
        {
            Console.ForegroundColor = c.Passed ? ConsoleColor.Green : ConsoleColor.Yellow;
            Console.Write(c.Passed ? "[PASS] " : "[WARN] ");
            Console.ResetColor();
            Console.WriteLine($"{c.Name}: {c.Detail}");
            if (!c.Passed && c.Name == "Operating System")
                allCriticalOk = false;
        }
        return allCriticalOk ? 0 : 1;
    }

    private static void PrintProviders()
    {
        Console.WriteLine("TrackX Supported ETW Providers");
        Console.WriteLine(new string('=', 75));
        Console.WriteLine("Kernel Logger Keywords: Process, Thread, ImageLoad, VirtualAlloc, FileIO, Registry, NetworkTCPIP, ALPC");
        Console.WriteLine();
        foreach (var p in ProviderRegistry.Providers)
        {
            Console.WriteLine($"  {p.Name,-42} {{{p.Guid}}} [{p.Category}]");
            Console.WriteLine($"      {p.Description}");
        }
    }

    private static void PrintSummary(ReportRoot report, MonitorConfig config)
    {
        Console.WriteLine();
        ConsoleHelper.Info($"Report saved: {Path.GetFullPath(config.OutputFile)}");
        if (!string.IsNullOrEmpty(config.ArtifactZipPath))
            ConsoleHelper.Info($"Artifacts saved: {Path.GetFullPath(config.ArtifactZipPath)} (Collected: {report.Statistics.TotalArtifactsCollected}, Deleted: {report.Statistics.TotalArtifactsDeleted}, Skipped: {report.Statistics.TotalArtifactsSkipped}, Locked: {report.Statistics.TotalArtifactsLocked}, Errors: {report.Statistics.TotalArtifactsFailed})");

        ConsoleHelper.Info($"Active Providers ({report.Diagnostics.ActiveProviders.Count}): {string.Join(", ", report.Diagnostics.ActiveProviders)}");
        ConsoleHelper.Info($"Processes Tracked: {report.Statistics.TotalProcesses} | Raw: {report.Statistics.RawEventsEnqueued} | Kept: {report.Statistics.TotalEvents} | Report Events: {report.Statistics.EventsInReport} (Coalesced: {report.Statistics.CoalescedEvents}, Filtered: {report.Statistics.FilteredEvents}) | Files: {report.Statistics.TotalFiles} | Registry: {report.Statistics.TotalRegistryActivities} | Connections: {report.Statistics.TotalConnections} | Correlations: {report.Statistics.TotalCorrelations}");

        if (report.Statistics.LostEvents > 0 || report.Statistics.DroppedEvents > 0)
        {
            ConsoleHelper.Warn($"Event loss detected! ETW Lost: {report.Statistics.LostEvents}, Pipeline Dropped: {report.Statistics.DroppedEvents}. Consider increasing --buffer-mb.");
        }

        if (report.Diagnostics.ProviderErrors.Count > 0)
        {
            ConsoleHelper.Warn($"Provider warnings ({report.Diagnostics.ProviderErrors.Count}): {string.Join("; ", report.Diagnostics.ProviderErrors.Take(3))}");
        }
    }

    private static string BuildLiveSummary(NormalizedEvent ev)
    {
        if (ev.Details.TryGetValue("ResolvedPath", out var rp) && rp != null) return rp.ToString() ?? "";
        if (ev.Details.TryGetValue("FilePath", out var fp) && fp != null) return fp.ToString() ?? "";
        if (ev.Details.TryGetValue("NormalizedPath", out var np) && np != null) return np.ToString() ?? "";
        if (ev.Details.TryGetValue("CommandLine", out var cmd) && cmd != null) return cmd.ToString() ?? "";
        if (ev.Details.TryGetValue("RemoteIp", out var rip) && rip != null)
        {
            ev.Details.TryGetValue("RemotePort", out var rport);
            ev.Details.TryGetValue("ResolvedDomain", out var dom);
            return dom != null ? $"{rip}:{rport} ({dom})" : $"{rip}:{rport}";
        }
        if (ev.Details.TryGetValue("QueryName", out var qn) && qn != null) return qn.ToString() ?? "";
        return JsonSerializer.Serialize(ev.Details);
    }

    private static void PrintHelp()
    {
        Console.WriteLine("TrackX v2.2.0 - Windows Process Runtime Behavior Analysis Tool");
        Console.WriteLine("Usage: TrackX.exe <target.exe> [options] [-- <target-args>]");
        Console.WriteLine("   or: TrackX.exe --pid <pid> [options]");
        Console.WriteLine();
        Console.WriteLine("General Options:");
        Console.WriteLine("  -o, --output <path>     Output JSON report path (default: proc_report.json)");
        Console.WriteLine("  -a, --artifacts <path>  Backup accessed/created files into ZIP");
        Console.WriteLine("  --pid <pid>             Attach to an already running process");
        Console.WriteLine("  --duration <seconds>    Stop tracing automatically after N seconds");
        Console.WriteLine("  --mode <auto|admin|user> Select privilege mode (default: auto)");
        Console.WriteLine("  --no-elevate            Do not prompt for UAC elevation in auto mode");
        Console.WriteLine("  --args <string>         Arguments to pass to target executable");
        Console.WriteLine("  --format <json>         Output format (default: json)");
        Console.WriteLine("  -v, --verbose           Show live events in console");
        Console.WriteLine("  -q, --quiet             Suppress banner and summary output");
        Console.WriteLine("  --buffer-mb <mb>        ETW session buffer size in MB (4..1024, default: 64)");
        Console.WriteLine("  --admin                 Launch target executable elevated (runas)");
        Console.WriteLine();
        Console.WriteLine("Filtering Options (reduce noise):");
        Console.WriteLine("  --filter-level <level>  Filter preset: none, standard (default), strict");
        Console.WriteLine("  --high-signal           Shortcut for --filter-level strict (drop Read/Query/Close chatter)");
        Console.WriteLine("  --no-filter             Shortcut for --filter-level none (also disables coalescing)");
        Console.WriteLine("  --no-coalesce           Disable collapsing repeated identical events in Events[]");
        Console.WriteLine("  --no-events             Omit raw Events[] array (keep aggregated Activities & Correlations)");
        Console.WriteLine("  --only <cats>           Only enable listed categories (e.g. process,network,filesystem)");
        Console.WriteLine("  --no-process            Disable process start/exit tracking");
        Console.WriteLine("  --no-filesystem         Disable file system I/O tracking");
        Console.WriteLine("  --no-registry           Disable registry activity tracking");
        Console.WriteLine("  --no-network            Disable network/DNS tracking");
        Console.WriteLine("  --no-threads            Disable thread tracking");
        Console.WriteLine("  --no-modules            Disable DLL/driver load/unload tracking");
        Console.WriteLine("  --exclude-path <pats>   Exclude file/registry paths matching pattern (* wildcard)");
        Console.WriteLine("  --include-path <pats>   Only keep file/registry paths matching pattern (* wildcard)");
        Console.WriteLine("  --exclude-event <pats>  Exclude EventTypes matching pattern (e.g. File:Read,Module:*)");
        Console.WriteLine("  --exclude-process <p>   Exclude events from process names (e.g. conhost.exe)");
        Console.WriteLine();
        Console.WriteLine("Monitoring Categories:");
        Console.WriteLine("  --process               Process start/exit tracking (default: on)");
        Console.WriteLine("  --filesystem            File system I/O tracking (default: on)");
        Console.WriteLine("  --registry              Registry activity tracking (default: on)");
        Console.WriteLine("  --network               TCP/UDP/DNS/HTTP/TLS tracking (default: on)");
        Console.WriteLine("  --threads               Thread start/exit tracking (default: on)");
        Console.WriteLine("  --modules               DLL/Driver load/unload tracking (default: on)");
        Console.WriteLine("  --memory                VirtualAlloc/VirtualFree tracking");
        Console.WriteLine("  --alpc                  ALPC, WMI, and RPC IPC tracking");
        Console.WriteLine("  --mapview               File MapView memory-mapped file tracking");
        Console.WriteLine("  --security              AMSI and Security Auditing providers");
        Console.WriteLine("  --powershell            PowerShell operational & script block events");
        Console.WriteLine("  --services              Service Control Manager & Task Scheduler events");
        Console.WriteLine("  --all                   Enable all monitoring categories");
        Console.WriteLine("  --paranoid              Enable all categories + maximum detail");
        Console.WriteLine();
        Console.WriteLine("Diagnostics & Info:");
        Console.WriteLine("  --diagnostics           Check system privileges and ETW readiness");
        Console.WriteLine("  --list-providers        List all supported ETW providers");
        Console.WriteLine("  --version               Show version information");
        Console.WriteLine("  -h, --help              Show this help message");
    }
}

internal static class ConsoleHelper
{
    public static void Header(MonitorConfig c, bool useAdminEtw)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine(c.AttachPid.HasValue
            ? $"[*] Target PID: {c.AttachPid.Value}"
            : $"[*] Target: {c.ExePath}");
        Console.WriteLine($"[*] Mode: {(useAdminEtw ? "Administrator (Full ETW)" : "StandardUser (User-Space Fallback)")}");
        Console.WriteLine($"[*] Output: {c.OutputFile}");
        if (!string.IsNullOrEmpty(c.ArtifactZipPath))
            Console.WriteLine($"[*] Artifacts: {c.ArtifactZipPath}");
        if (c.DurationSeconds.HasValue)
            Console.WriteLine($"[*] Duration: {c.DurationSeconds.Value}s");
        Console.ResetColor();
        Console.WriteLine(new string('-', 60));
    }

    public static void Info(string msg) => Write(ConsoleColor.Gray, "[INFO] " + msg);
    public static void Warn(string msg) => Write(ConsoleColor.Yellow, "[WARN] " + msg);
    public static void Error(string msg) => Write(ConsoleColor.Red, "[ERR ] " + msg);

    public static void LiveEvent(string type, string detail)
    {
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write($"[{DateTime.UtcNow:HH:mm:ss}] ");

        Console.ForegroundColor = type switch
        {
            var t when t.StartsWith("File", StringComparison.Ordinal) => ConsoleColor.Magenta,
            var t when t.StartsWith("Net", StringComparison.Ordinal) || t.StartsWith("DNS", StringComparison.Ordinal) || t.StartsWith("HTTP", StringComparison.Ordinal) => ConsoleColor.Cyan,
            var t when t.StartsWith("Registry", StringComparison.Ordinal) => ConsoleColor.Yellow,
            var t when t.Contains("Exit", StringComparison.Ordinal) => ConsoleColor.Red,
            _ => ConsoleColor.Green
        };

        Console.Write(type.PadRight(20));
        Console.ResetColor();

        if (detail.Length > 72) detail = detail[..69] + "...";
        Console.WriteLine(" " + detail);
    }

    private static void Write(ConsoleColor c, string msg)
    {
        Console.ForegroundColor = c;
        Console.WriteLine(msg);
        Console.ResetColor();
    }
}
