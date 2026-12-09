using System.Diagnostics;
using TrackX.Core.Artifacts;
using TrackX.Core.Correlation;
using TrackX.Core.Diagnostics;
using TrackX.Core.ETW;
using TrackX.Core.Models;
using TrackX.Core.Native;
using TrackX.Core.Pipeline;
using TrackX.Core.Reporting;

namespace TrackX.Core.Tracking;

public sealed class ProcessMonitorEngine : IAsyncDisposable
{
    private readonly MonitorConfig _config;
    private readonly ProcessTracker _processTracker = new();
    private readonly FileTracker _fileTracker = new();
    private readonly RegistryTracker _registryTracker = new();
    private readonly NetworkTracker _networkTracker = new();
    private readonly CorrelationEngine _correlationEngine = new();
    private readonly RuntimeDiagnostics _diagnostics = new();
    private readonly ArtifactManager _artifactManager;
    private readonly EventPipeline _pipeline;
    private readonly EtwSessionManager _etwManager;
    private readonly CancellationTokenSource _cts = new();

    private Process? _rootProc;
    private int _stopRequested;

    public ProcessTracker ProcessTracker => _processTracker;
    public RuntimeDiagnostics Diagnostics => _diagnostics;
    public EventPipeline Pipeline => _pipeline;

    public ProcessMonitorEngine(MonitorConfig config)
    {
        _config = config;
        _artifactManager = new ArtifactManager(
            config.ArtifactZipPath,
            config.OutputFile,
            config.MaxArtifactFileSizeBytes,
            config.MaxTotalArtifactsBytes);

        _pipeline = new EventPipeline(
            config,
            _processTracker,
            _fileTracker,
            _registryTracker,
            _networkTracker,
            _correlationEngine,
            _artifactManager,
            _diagnostics);

        _etwManager = new EtwSessionManager(config, _processTracker, _pipeline, _diagnostics);
    }

    public void RequestStop()
    {
        if (Interlocked.Exchange(ref _stopRequested, 1) == 0)
        {
            try { _cts.Cancel(); } catch { }
        }
    }

    public bool EffectiveUseAdminEtw
    {
        get
        {
            bool isAdmin = WindowsNative.IsAdministrator();
            return _config.Mode switch
            {
                ExecutionMode.Admin => isAdmin
                    ? true
                    : throw new UnauthorizedAccessException(
                        "--mode admin requires Administrator privileges. Re-run in an elevated terminal or use --mode user / --mode auto."),
                ExecutionMode.User => false,
                _ => isAdmin
            };
        }
    }

    public async Task<ReportRoot> RunAsync(CancellationToken externalToken = default)
    {
        bool useAdminEtw = EffectiveUseAdminEtw;

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token, externalToken);
        if (_config.DurationSeconds.HasValue && _config.DurationSeconds.Value > 0)
            linkedCts.CancelAfter(TimeSpan.FromSeconds(_config.DurationSeconds.Value));

        string sessionId = Guid.NewGuid().ToString("D");
        DateTime sessionStartUtc = DateTime.UtcNow;

        if (_config.FlushDnsOnStart && useAdminEtw)
            TryFlushDns();

        Task etwTask;
        if (useAdminEtw)
        {
            // Start ETW session slightly before launching target so we don't miss early child spawns
            etwTask = _etwManager.RunAsync(linkedCts.Token);
            await Task.Delay(150, CancellationToken.None).ConfigureAwait(false);
        }
        else
        {
            _diagnostics.EtwSessionStatus = "Disabled (StandardUser Mode)";
            _diagnostics.AddWarning("Running in StandardUser (Non-Admin) Mode: Kernel ETW is disabled; using Toolhelp32 process polling + IpHlpApi network polling.");
            etwTask = WaitForCancellationAsync(linkedCts.Token);
        }

        TargetInfo? targetInfo = null;
        string mode;

        if (_config.AttachPid.HasValue)
        {
            mode = "Attach";
            int pid = _config.AttachPid.Value;
            using var proc = Process.GetProcessById(pid);
            string imgPath = string.Empty;
            try { imgPath = proc.MainModule?.FileName ?? string.Empty; } catch { }

            var rootInfo = _processTracker.RegisterRootProcess(
                pid, 0, proc.ProcessName, imgPath, string.Empty, null, DateTime.UtcNow, isAttached: true);

            targetInfo = ReportWriter.BuildTargetInfo(imgPath, null);
            EnqueueProcessStartEvent(rootInfo);

            // Watch attached process exit if no duration was specified
            _ = WatchAttachedProcessExitAsync(proc, rootInfo.Pid, linkedCts.Token);
        }
        else
        {
            mode = "Launch";
            targetInfo = ReportWriter.BuildTargetInfo(_config.ExePath, _config.TargetArguments);
            StartTargetProcess(linkedCts.Token);
        }

        // Wait for tree empty (only in Launch mode when no explicit duration, or when root exits and no children remain)
        _processTracker.OnTreeBecameEmpty += _ =>
        {
            Task.Run(async () =>
            {
                await Task.Delay(400).ConfigureAwait(false);
                if (_processTracker.ActiveCount == 0)
                    RequestStop();
            });
        };

        var fallbackProcTask = !useAdminEtw && _config.EnableProcess
            ? PollProcessesFallbackAsync(linkedCts.Token)
            : Task.CompletedTask;

        var fallbackNetTask = !useAdminEtw && _config.EnableNetwork
            ? PollNetworkFallbackAsync(linkedCts.Token)
            : Task.CompletedTask;

        try
        {
            await Task.WhenAll(etwTask, fallbackProcTask, fallbackNetTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }

        // Drain pipeline and finalize artifacts
        await _pipeline.CompleteAndDrainAsync().ConfigureAwait(false);
        await _artifactManager.FinalizeAsync().ConfigureAwait(false);

        DateTime sessionEndUtc = DateTime.UtcNow;

        var processes = _processTracker.GetAllProcesses().ToList();
        var tree = _processTracker.BuildProcessTree();
        var events = _pipeline.GetEventsSnapshot();
        var files = _fileTracker.GetAllActivities().ToList();
        var regs = _registryTracker.GetAllActivities().ToList();
        var conns = _networkTracker.GetAllConnections().ToList();
        var dns = _networkTracker.GetAllDnsQueries().ToList();
        var corrs = _correlationEngine.GetAllCorrelations().ToList();
        var artifacts = _artifactManager.GetRecords().ToList();
        var diag = _diagnostics.ToDiagnosticsInfo(_artifactManager.GetErrors());

        bool isTraceComplete = diag.LostEventCount == 0 && diag.DroppedEventCount == 0;
        if (!isTraceComplete)
        {
            diag.Warnings.Add(
                $"Incomplete trace: ETW LostEvents={diag.LostEventCount}, Pipeline DroppedEvents={diag.DroppedEventCount}. " +
                "Consider increasing --buffer-mb or reducing noise with --high-signal.");
        }

        var artifactBreakdown = artifacts
            .GroupBy(a => a.Status)
            .ToDictionary(g => g.Key, g => g.Count());

        var report = new ReportRoot
        {
            SchemaVersion = "2.0",
            Tool = new ToolInfo(),
            Session = new SessionInfo
            {
                Id = sessionId,
                StartTimeUtc = sessionStartUtc,
                EndTimeUtc = sessionEndUtc,
                IsElevated = WindowsNative.IsAdministrator(),
                PrivilegeMode = useAdminEtw ? "Administrator (Full ETW)" : "StandardUser (User-Space Fallback)",
                Mode = mode,
                AttachedPid = _config.AttachPid,
                EnabledCategories = GetEnabledCategories(),
                ModeCapabilities = useAdminEtw
                    ? new List<string>
                    {
                        "ETW Kernel Logger (Process/Thread/Module/File/Registry/Network/Memory/ALPC)",
                        "ETW User Providers (DNS/HTTP/TLS/WMI/RPC/AMSI/PowerShell/Services)",
                        "Token & PEB Metadata Enrichment",
                        "Real-time Artifact Capture"
                    }
                    : new List<string>
                    {
                        "Root Process Launch/Attach & StdOut/StdErr",
                        "Toolhelp32 Child Process Polling (200ms)",
                        "Token & PEB Metadata Enrichment",
                        "IpHlpApi IPv4/IPv6 TCP Table Polling (1000ms)"
                    }
            },
            Target = targetInfo,
            Statistics = new StatisticsInfo
            {
                TotalProcesses = processes.Count,
                RawEventsEnqueued = _pipeline.RawEventsEnqueued,
                TotalEvents = _pipeline.TotalEvents,
                EventsInReport = events.Count,
                FilteredEvents = _pipeline.FilteredEvents,
                CoalescedEvents = _pipeline.CoalescedEvents,
                TruncatedEvents = _pipeline.TruncatedEvents,
                LostEvents = diag.LostEventCount,
                DroppedEvents = diag.DroppedEventCount,
                IsTraceComplete = isTraceComplete,
                TotalFiles = files.Count,
                TotalRegistryActivities = regs.Count,
                TotalConnections = conns.Count,
                TotalDnsQueries = dns.Count,
                TotalCorrelations = corrs.Count,
                TotalArtifactsCollected = artifacts.Count(a => a.Status == nameof(ArtifactStatus.Collected)),
                TotalArtifactsDeleted = artifacts.Count(a => a.Status == nameof(ArtifactStatus.DeletedBeforeCapture)),
                TotalArtifactsSkipped = artifacts.Count(a =>
                    a.Status == nameof(ArtifactStatus.SkippedTooLarge) ||
                    a.Status == nameof(ArtifactStatus.SkippedSystemOrNoisy) ||
                    a.Status == nameof(ArtifactStatus.SkippedPathTraversal) ||
                    a.Status == nameof(ArtifactStatus.SkippedBudgetExceeded)),
                TotalArtifactsLocked = artifacts.Count(a => a.Status == nameof(ArtifactStatus.LockedTimeout)),
                TotalArtifactsFailed = artifacts.Count(a => a.Status == nameof(ArtifactStatus.Failed)),
                ArtifactStatusBreakdown = artifactBreakdown
            },
            Processes = processes,
            ProcessTree = tree,
            Events = events,
            FileActivities = files,
            RegistryActivities = regs,
            NetworkActivities = conns,
            DnsActivities = dns,
            Correlations = corrs,
            Artifacts = artifacts,
            Diagnostics = diag
        };

        await ReportWriter.WriteAtomicAsync(_config.OutputFile, report).ConfigureAwait(false);
        return report;
    }

    private void StartTargetProcess(CancellationToken token)
    {
        var psi = new ProcessStartInfo(_config.ExePath)
        {
            Arguments = _config.TargetArguments,
            WorkingDirectory = Path.GetDirectoryName(Path.GetFullPath(_config.ExePath)) ?? Environment.CurrentDirectory,
            UseShellExecute = _config.RunAsAdmin,
            RedirectStandardOutput = !_config.RunAsAdmin,
            RedirectStandardError = !_config.RunAsAdmin,
            CreateNoWindow = !_config.RunAsAdmin
        };

        if (_config.RunAsAdmin)
            psi.Verb = "runas";

        _rootProc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        if (!_rootProc.Start())
            throw new InvalidOperationException($"Failed to start target '{_config.ExePath}'.");

        int pid = _rootProc.Id;
        var rootInfo = _processTracker.RegisterRootProcess(
            pid,
            Environment.ProcessId,
            Path.GetFileName(_config.ExePath),
            Path.GetFullPath(_config.ExePath),
            string.IsNullOrEmpty(_config.TargetArguments)
                ? _config.ExePath
                : $"{_config.ExePath} {_config.TargetArguments}",
            psi.WorkingDirectory,
            DateTime.UtcNow);

        EnqueueProcessStartEvent(rootInfo);

        _rootProc.Exited += (_, _) =>
        {
            int? exitCode = null;
            try { exitCode = _rootProc.ExitCode; } catch { }
            var exited = _processTracker.HandleProcessStop(pid, exitCode, DateTime.UtcNow);
            if (exited != null)
            {
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = exited.ExitTimeUtc ?? DateTime.UtcNow,
                    Provider = "TrackX-Launcher",
                    EventName = "ProcessExited",
                    EventType = "Process:Exit",
                    ProcessId = pid,
                    Category = EventCategory.Process,
                    SourceKind = EventSourceKind.SystemQuery,
                    Status = exitCode.HasValue ? $"ExitCode={exitCode.Value}" : null,
                    Details = new Dictionary<string, object?>
                    {
                        ["ProcessInstanceId"] = exited.InstanceId,
                        ["ExitCode"] = exitCode,
                        ["LifetimeMs"] = exited.LifetimeMs
                    }
                });
            }
        };

        if (!_config.RunAsAdmin)
        {
            _ = ReadStreamAsync(_rootProc.StandardOutput, pid, "StdOut", token);
            _ = ReadStreamAsync(_rootProc.StandardError, pid, "StdErr", token);
        }
    }

    private void EnqueueProcessStartEvent(ProcessInfo proc)
    {
        _pipeline.TryEnqueue(new RawEventItem
        {
            TimestampUtc = proc.StartTimeUtc,
            Provider = "TrackX-Launcher",
            EventName = "ProcessStarted",
            EventType = "Process:Start",
            ProcessId = proc.Pid,
            ParentProcessId = proc.ParentPid,
            Category = EventCategory.Process,
            SourceKind = EventSourceKind.SystemQuery,
            Details = new Dictionary<string, object?>
            {
                ["ProcessInstanceId"] = proc.InstanceId,
                ["ImagePath"] = proc.ImagePath,
                ["CommandLine"] = proc.CommandLine,
                ["Architecture"] = proc.Architecture,
                ["IntegrityLevel"] = proc.IntegrityLevel,
                ["IsElevated"] = proc.IsElevated
            }
        });
    }

    private async Task ReadStreamAsync(StreamReader reader, int pid, string streamName, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                string? line = await reader.ReadLineAsync(token).ConfigureAwait(false);
                if (line == null) break;

                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = DateTime.UtcNow,
                    Provider = "Process-Console",
                    EventName = streamName,
                    EventType = $"Process:{streamName}",
                    ProcessId = pid,
                    Category = EventCategory.Process,
                    SourceKind = EventSourceKind.ProcessOutput,
                    Details = new Dictionary<string, object?> { ["Line"] = line }
                });
            }
        }
        catch { }
    }

    private async Task WatchAttachedProcessExitAsync(Process proc, int pid, CancellationToken token)
    {
        try
        {
            await proc.WaitForExitAsync(token).ConfigureAwait(false);
            int? exitCode = null;
            try { exitCode = proc.ExitCode; } catch { }
            _processTracker.HandleProcessStop(pid, exitCode, DateTime.UtcNow);
        }
        catch { }
    }

    private static async Task WaitForCancellationAsync(CancellationToken token)
    {
        try { await Task.Delay(Timeout.Infinite, token).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
    }

    private async Task PollProcessesFallbackAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                var snapshot = WindowsNative.GetProcessSnapshot();
                var livePids = new HashSet<int>(snapshot.Count);
                foreach (var entry in snapshot)
                    livePids.Add(entry.Pid);

                // Discover newly spawned child processes
                foreach (var entry in snapshot)
                {
                    if (entry.Pid <= 4) continue;
                    if (!_processTracker.IsPidMonitored(entry.Pid) && _processTracker.IsPidMonitored(entry.ParentPid))
                    {
                        var child = _processTracker.HandleProcessStart(
                            entry.Pid,
                            entry.ParentPid,
                            entry.ExeName,
                            null,
                            null,
                            null,
                            DateTime.UtcNow);

                        if (child != null)
                        {
                            _pipeline.TryEnqueue(new RawEventItem
                            {
                                TimestampUtc = child.StartTimeUtc,
                                Provider = "Toolhelp32-Poll",
                                EventName = "ProcessDiscovered",
                                EventType = "Process:Start",
                                ProcessId = child.Pid,
                                ParentProcessId = child.ParentPid,
                                Category = EventCategory.Process,
                                SourceKind = EventSourceKind.SystemQuery,
                                Details = new Dictionary<string, object?>
                                {
                                    ["ProcessInstanceId"] = child.InstanceId,
                                    ["ParentInstanceId"] = child.ParentInstanceId,
                                    ["Name"] = child.Name,
                                    ["ImagePath"] = child.ImagePath
                                }
                            });
                        }
                    }
                }

                // Detect exited monitored processes
                foreach (var tracked in _processTracker.GetAllProcesses())
                {
                    if (!tracked.HasExited && !livePids.Contains(tracked.Pid))
                    {
                        var exited = _processTracker.HandleProcessStop(tracked.Pid, null, DateTime.UtcNow);
                        if (exited != null)
                        {
                            _pipeline.TryEnqueue(new RawEventItem
                            {
                                TimestampUtc = exited.ExitTimeUtc ?? DateTime.UtcNow,
                                Provider = "Toolhelp32-Poll",
                                EventName = "ProcessExited",
                                EventType = "Process:Exit",
                                ProcessId = exited.Pid,
                                Category = EventCategory.Process,
                                SourceKind = EventSourceKind.SystemQuery,
                                Details = new Dictionary<string, object?>
                                {
                                    ["ProcessInstanceId"] = exited.InstanceId,
                                    ["LifetimeMs"] = exited.LifetimeMs
                                }
                            });
                        }
                    }
                }

                await Task.Delay(200, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private async Task PollNetworkFallbackAsync(CancellationToken token)
    {
        var seen = new HashSet<string>();
        while (!token.IsCancellationRequested)
        {
            try
            {
                foreach (var proc in _processTracker.GetAllProcesses().Where(p => !p.HasExited))
                {
                    var conns = WindowsNative.GetTcpConnections(proc.Pid);
                    foreach (var c in conns)
                    {
                        string key = $"{proc.InstanceId}:{c.Remote}:{c.State}";
                        if (seen.Add(key))
                        {
                            _pipeline.TryEnqueue(new RawEventItem
                            {
                                TimestampUtc = DateTime.UtcNow,
                                Provider = "IpHlpApi-Poll",
                                EventName = "TcpTablePoll",
                                EventType = "Net:TCP_Observed",
                                ProcessId = proc.Pid,
                                Category = EventCategory.Network,
                                SourceKind = EventSourceKind.SystemQuery,
                                Status = c.State,
                                Details = new Dictionary<string, object?>
                                {
                                    ["Protocol"] = "TCP",
                                    ["Operation"] = c.State == "ESTABLISHED" ? "Connect" : c.State,
                                    ["LocalIp"] = c.Local.Address.ToString(),
                                    ["LocalPort"] = c.Local.Port,
                                    ["RemoteIp"] = c.Remote.Address.ToString(),
                                    ["RemotePort"] = c.Remote.Port
                                }
                            });
                        }
                    }
                }
                await Task.Delay(1000, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private List<string> GetEnabledCategories()
    {
        var list = new List<string>();
        if (_config.EnableProcess) list.Add("Process");
        if (_config.EnableFileSystem) list.Add("FileSystem");
        if (_config.EnableRegistry) list.Add("Registry");
        if (_config.EnableNetwork) list.Add("Network");
        if (_config.EnableThreads) list.Add("Threads");
        if (_config.EnableModules) list.Add("Modules");
        if (_config.EnableMemory) list.Add("Memory");
        if (_config.EnableAlpc) list.Add("ALPC/IPC");
        if (_config.EnableMapView) list.Add("MapView");
        if (_config.EnableSecurity) list.Add("Security");
        if (_config.EnablePowerShell) list.Add("PowerShell");
        if (_config.EnableServices) list.Add("Services");
        return list;
    }

    private static void TryFlushDns()
    {
        try
        {
            var psi = new ProcessStartInfo("ipconfig", "/flushdns")
            {
                CreateNoWindow = true,
                UseShellExecute = false
            };
            Process.Start(psi)?.WaitForExit(3000);
        }
        catch { }
    }

    public async ValueTask DisposeAsync()
    {
        RequestStop();
        await _pipeline.DisposeAsync().ConfigureAwait(false);
        await _artifactManager.DisposeAsync().ConfigureAwait(false);
        _rootProc?.Dispose();
        _cts.Dispose();
    }
}
