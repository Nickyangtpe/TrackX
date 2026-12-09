using System.Collections.Concurrent;
using TrackX.Core.Models;
using TrackX.Core.Native;

namespace TrackX.Core.Tracking;

public sealed class ProcessTracker
{
    private readonly ConcurrentDictionary<int, ProcessInfo> _activeByPid = new();
    private readonly ConcurrentDictionary<int, ProcessInfo> _recentlyExitedByPid = new();
    private readonly ConcurrentDictionary<string, ProcessInfo> _allProcesses = new();
    private long _sequence;

    public event Action<ProcessInfo>? OnTreeBecameEmpty;

    public int ActiveCount => _activeByPid.Count;
    public int TotalTrackedCount => _allProcesses.Count;

    public bool IsPidMonitored(int pid) => _activeByPid.ContainsKey(pid);

    public ProcessInfo RegisterRootProcess(
        int pid,
        int parentPid,
        string name,
        string imagePath,
        string commandLine,
        string? workingDirectory,
        DateTime startTimeUtc,
        bool isAttached = false)
    {
        var instanceId = NextInstanceId(pid);
        var info = new ProcessInfo
        {
            InstanceId = instanceId,
            Pid = pid,
            ParentPid = parentPid,
            ParentInstanceId = null,
            ParentRelationshipStatus = isAttached ? "AttachedRoot" : "TargetRoot",
            Name = name,
            ImagePath = imagePath,
            CommandLine = commandLine,
            WorkingDirectory = workingDirectory,
            StartTimeUtc = startTimeUtc,
            IsTargetRoot = true
        };

        EnrichFromOs(info);
        _allProcesses[instanceId] = info;
        _activeByPid[pid] = info;
        return info;
    }

    public ProcessInfo? HandleProcessStart(
        int pid,
        int parentPid,
        string name,
        string? imagePath,
        string? commandLine,
        int? sessionId,
        DateTime startTimeUtc)
    {
        // Check if parent is monitored (active or exited within last 5 seconds)
        ProcessInfo? parent = null;
        string parentRelStatus = "Unknown";

        if (_activeByPid.TryGetValue(parentPid, out var activeParent))
        {
            parent = activeParent;
            parentRelStatus = "Confirmed";
        }
        else if (_recentlyExitedByPid.TryGetValue(parentPid, out var exitedParent) &&
                 exitedParent.ExitTimeUtc.HasValue &&
                 (startTimeUtc - exitedParent.ExitTimeUtc.Value).TotalSeconds <= 5)
        {
            parent = exitedParent;
            parentRelStatus = "Confirmed (ParentRecentlyExited)";
        }

        if (parent == null)
            return null;

        // Handle PID reuse if an old process with the same PID is still in _activeByPid
        if (_activeByPid.TryRemove(pid, out var previousWithSamePid))
        {
            previousWithSamePid.HasExited = true;
            previousWithSamePid.ExitTimeUtc ??= startTimeUtc;
            _recentlyExitedByPid[pid] = previousWithSamePid;
        }

        var instanceId = NextInstanceId(pid);
        var child = new ProcessInfo
        {
            InstanceId = instanceId,
            Pid = pid,
            ParentPid = parentPid,
            ParentInstanceId = parent.InstanceId,
            ParentRelationshipStatus = parentRelStatus,
            Name = string.IsNullOrWhiteSpace(name) ? Path.GetFileName(imagePath ?? $"pid_{pid}") : name,
            ImagePath = WindowsNative.NormalizeNtPath(imagePath),
            CommandLine = commandLine ?? string.Empty,
            SessionId = sessionId,
            StartTimeUtc = startTimeUtc,
            IsTargetRoot = false
        };

        EnrichFromOs(child);
        _allProcesses[instanceId] = child;
        _activeByPid[pid] = child;

        lock (parent.ChildInstanceIds)
        {
            parent.ChildInstanceIds.Add(instanceId);
        }

        return child;
    }

    public ProcessInfo? HandleProcessStop(int pid, int? exitCode, DateTime exitTimeUtc)
    {
        if (!_activeByPid.TryRemove(pid, out var proc))
            return null;

        proc.HasExited = true;
        proc.ExitTimeUtc = exitTimeUtc;
        if (exitCode.HasValue)
            proc.ExitCode = exitCode.Value;

        _recentlyExitedByPid[pid] = proc;

        if (_activeByPid.IsEmpty)
            OnTreeBecameEmpty?.Invoke(proc);

        return proc;
    }

    public ProcessInfo? ResolveProcess(int pid, DateTime? eventTimeUtc = null)
    {
        if (_activeByPid.TryGetValue(pid, out var active))
            return active;

        if (eventTimeUtc.HasValue &&
            _recentlyExitedByPid.TryGetValue(pid, out var exited) &&
            exited.ExitTimeUtc.HasValue &&
            (eventTimeUtc.Value - exited.ExitTimeUtc.Value).TotalSeconds <= 2)
        {
            return exited;
        }

        return null;
    }

    public ProcessInfo? GetByInstanceId(string instanceId)
    {
        _allProcesses.TryGetValue(instanceId, out var proc);
        return proc;
    }

    public IReadOnlyList<ProcessInfo> GetAllProcesses()
    {
        return _allProcesses.Values
            .OrderBy(p => p.StartTimeUtc)
            .ToList();
    }

    public List<ProcessTreeNode> BuildProcessTree()
    {
        var all = GetAllProcesses();
        var nodes = new Dictionary<string, ProcessTreeNode>(all.Count);

        foreach (var p in all)
        {
            nodes[p.InstanceId] = new ProcessTreeNode
            {
                InstanceId = p.InstanceId,
                Pid = p.Pid,
                Name = p.Name,
                CommandLine = p.CommandLine,
                StartTimeUtc = p.StartTimeUtc,
                ExitTimeUtc = p.ExitTimeUtc,
                ExitCode = p.ExitCode
            };
        }

        var roots = new List<ProcessTreeNode>();
        foreach (var p in all)
        {
            var node = nodes[p.InstanceId];
            if (p.ParentInstanceId != null && nodes.TryGetValue(p.ParentInstanceId, out var parentNode))
            {
                parentNode.Children.Add(node);
            }
            else
            {
                roots.Add(node);
            }
        }

        return roots;
    }

    private string NextInstanceId(int pid)
    {
        long seq = Interlocked.Increment(ref _sequence);
        return $"p{pid}_{seq}";
    }

    private static void EnrichFromOs(ProcessInfo info)
    {
        var meta = WindowsNative.GetProcessMetadata(info.Pid);
        if (string.IsNullOrEmpty(info.ImagePath) && !string.IsNullOrEmpty(meta.ImagePath))
            info.ImagePath = meta.ImagePath;

        info.Architecture ??= meta.Architecture;
        info.User ??= meta.User;
        info.Sid ??= meta.Sid;
        info.SessionId ??= meta.SessionId;
        info.IntegrityLevel ??= meta.IntegrityLevel;
        info.IsElevated ??= meta.IsElevated;
        info.WorkingDirectory ??= meta.WorkingDirectory;
        info.EnvironmentMetadata ??= meta.EnvironmentMetadata;

        if (!string.IsNullOrEmpty(info.ImagePath) && string.IsNullOrEmpty(info.ImageSha256))
            info.ImageSha256 = WindowsNative.ComputeFileSha256(info.ImagePath);
    }
}
