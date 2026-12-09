using System.Collections.Concurrent;
using TrackX.Core.Models;

namespace TrackX.Core.Correlation;

public sealed class CorrelationEngine
{
    private readonly ConcurrentDictionary<string, CorrelationRecord> _correlations = new();
    private readonly ConcurrentDictionary<string, List<(long EventId, string Path, DateTime TimeUtc)>> _writtenExecutablesByProc = new();
    private long _seq;

    private static readonly string[] ExecutableExtensions =
    {
        ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi"
    };

    public void OnNormalizedEvent(
        NormalizedEvent ev,
        FileActivityRecord? fileActivity = null,
        RegistryActivityRecord? regActivity = null,
        NetworkActivityRecord? netActivity = null,
        DnsActivityRecord? dnsActivity = null)
    {
        if (fileActivity != null)
        {
            string corrId = $"corr_file_{fileActivity.FileActivityId}";
            ev.Correlation = new EventCorrelationInfo
            {
                CorrelationId = corrId,
                RelatedEntityId = fileActivity.FileActivityId,
                Confidence = !string.IsNullOrEmpty(fileActivity.FileObject) ? "Confirmed" : "High",
                Note = fileActivity.WasRenamed ? $"Renamed from {string.Join(" -> ", fileActivity.PreviousPaths)}" : null
            };

            UpsertCorrelation(
                corrId,
                "FileLifecycle",
                ev.Correlation.Confidence,
                $"File operations [{string.Join(", ", fileActivity.Operations)}] on {fileActivity.CurrentPath}",
                ev.ProcessInstanceId,
                ev.ProcessId,
                ev.EventId,
                fileActivity.FileActivityId,
                ev.TimestampUtc);

            if ((fileActivity.WasCreated || fileActivity.WasModified) &&
                IsExecutablePath(fileActivity.CurrentPath))
            {
                var list = _writtenExecutablesByProc.GetOrAdd(ev.ProcessInstanceId, _ => new());
                lock (list)
                {
                    if (list.Count < 128)
                        list.Add((ev.EventId, fileActivity.CurrentPath, ev.TimestampUtc));
                }
            }
        }
        else if (netActivity != null)
        {
            string corrId = $"corr_net_{netActivity.ConnectionId}";
            ev.Correlation = new EventCorrelationInfo
            {
                CorrelationId = corrId,
                RelatedEntityId = netActivity.ConnectionId,
                Confidence = netActivity.DomainConfidence,
                Note = netActivity.ResolvedDomain != null
                    ? $"{netActivity.ResolvedDomain} ({netActivity.CorrelationNote})"
                    : netActivity.CorrelationNote
            };

            UpsertCorrelation(
                corrId,
                "NetworkSession",
                netActivity.DomainConfidence,
                $"{netActivity.Protocol} {netActivity.RemoteIp}:{netActivity.RemotePort}" +
                (netActivity.ResolvedDomain != null ? $" ({netActivity.ResolvedDomain})" : ""),
                ev.ProcessInstanceId,
                ev.ProcessId,
                ev.EventId,
                netActivity.ConnectionId,
                ev.TimestampUtc);
        }
        else if (dnsActivity != null)
        {
            string corrId = $"corr_dns_{dnsActivity.DnsId}";
            ev.Correlation = new EventCorrelationInfo
            {
                CorrelationId = corrId,
                RelatedEntityId = dnsActivity.DnsId,
                Confidence = "Confirmed"
            };
        }
        else if (regActivity != null)
        {
            string corrId = $"corr_reg_{regActivity.RegistryActivityId}";
            ev.Correlation = new EventCorrelationInfo
            {
                CorrelationId = corrId,
                RelatedEntityId = regActivity.RegistryActivityId,
                Confidence = "Confirmed"
            };
        }

        // Cross-provider: Remote Thread Injection
        if (ev.EventType == "Thread:RemoteStart")
        {
            string corrId = $"corr_rthread_{Interlocked.Increment(ref _seq)}";
            ev.Correlation = new EventCorrelationInfo
            {
                CorrelationId = corrId,
                Confidence = "Confirmed",
                Note = "Thread created by a different process"
            };
            UpsertCorrelation(
                corrId,
                "RemoteThreadCreation",
                "Confirmed",
                $"Remote thread TID:{ev.ThreadId} in PID:{ev.ProcessId}",
                ev.ProcessInstanceId,
                ev.ProcessId,
                ev.EventId,
                ev.ProcessInstanceId,
                ev.TimestampUtc);
        }

        // Cross-provider: Drop & Execute / Drop & Load
        if (ev.EventType == "Process:Start" &&
            ev.Details.TryGetValue("ImagePath", out var imgObj) &&
            imgObj is string spawnedPath &&
            !string.IsNullOrEmpty(spawnedPath) &&
            ev.Details.TryGetValue("ParentInstanceId", out var parentInstObj) &&
            parentInstObj is string parentInstId &&
            _writtenExecutablesByProc.TryGetValue(parentInstId, out var droppedList))
        {
            lock (droppedList)
            {
                var match = droppedList.FirstOrDefault(x =>
                    string.Equals(x.Path, spawnedPath, StringComparison.OrdinalIgnoreCase) &&
                    x.TimeUtc <= ev.TimestampUtc);

                if (match.EventId != 0)
                {
                    string corrId = $"corr_dropexec_{Interlocked.Increment(ref _seq)}";
                    UpsertCorrelation(
                        corrId,
                        "DropAndExecute",
                        "Confirmed",
                        $"Parent {parentInstId} created/modified {spawnedPath} and spawned PID:{ev.ProcessId}",
                        parentInstId,
                        ev.ProcessId,
                        match.EventId,
                        ev.ProcessInstanceId,
                        match.TimeUtc);
                    UpsertCorrelation(
                        corrId,
                        "DropAndExecute",
                        "Confirmed",
                        $"Parent {parentInstId} created/modified {spawnedPath} and spawned PID:{ev.ProcessId}",
                        parentInstId,
                        ev.ProcessId,
                        ev.EventId,
                        ev.ProcessInstanceId,
                        ev.TimestampUtc);
                }
            }
        }
    }

    public void RecordProcessSpawnCorrelation(ProcessInfo parent, ProcessInfo child, long eventId)
    {
        string corrId = $"corr_spawn_{child.InstanceId}";
        UpsertCorrelation(
            corrId,
            "ParentChildSpawn",
            child.ParentRelationshipStatus.StartsWith("Confirmed", StringComparison.Ordinal) ? "Confirmed" : "Estimated",
            $"{parent.Name} (PID:{parent.Pid}) -> {child.Name} (PID:{child.Pid})",
            parent.InstanceId,
            parent.Pid,
            eventId,
            child.InstanceId,
            child.StartTimeUtc);
    }

    private void UpsertCorrelation(
        string corrId,
        string type,
        string confidence,
        string summary,
        string processInstanceId,
        int pid,
        long eventId,
        string entityRef,
        DateTime timestampUtc)
    {
        var rec = _correlations.GetOrAdd(corrId, _ => new CorrelationRecord
        {
            CorrelationId = corrId,
            CorrelationType = type,
            Confidence = confidence,
            Summary = summary,
            ProcessInstanceId = processInstanceId,
            ProcessId = pid,
            StartTimeUtc = timestampUtc,
            EndTimeUtc = timestampUtc
        });

        lock (rec)
        {
            if (rec.EventIds.Count < 64 && !rec.EventIds.Contains(eventId))
                rec.EventIds.Add(eventId);
            if (!rec.EntityRefs.Contains(entityRef))
                rec.EntityRefs.Add(entityRef);
            if (timestampUtc < rec.StartTimeUtc) rec.StartTimeUtc = timestampUtc;
            if (timestampUtc > rec.EndTimeUtc) rec.EndTimeUtc = timestampUtc;
            rec.Summary = summary;
            rec.Confidence = confidence;
        }
    }

    private static bool IsExecutablePath(string path)
    {
        foreach (var ext in ExecutableExtensions)
        {
            if (path.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public IReadOnlyList<CorrelationRecord> GetAllCorrelations() =>
        _correlations.Values.OrderBy(c => c.StartTimeUtc).ToList();
}
