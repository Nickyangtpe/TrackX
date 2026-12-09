using System.Diagnostics;
using System.Threading.Channels;
using TrackX.Core.Artifacts;
using TrackX.Core.Correlation;
using TrackX.Core.Diagnostics;
using TrackX.Core.Filtering;
using TrackX.Core.Models;
using TrackX.Core.Native;
using TrackX.Core.Tracking;

namespace TrackX.Core.Pipeline;

public sealed class EventPipeline : IAsyncDisposable
{
    private readonly MonitorConfig _config;
    private readonly ProcessTracker _processTracker;
    private readonly FileTracker _fileTracker;
    private readonly RegistryTracker _registryTracker;
    private readonly NetworkTracker _networkTracker;
    private readonly CorrelationEngine _correlationEngine;
    private readonly ArtifactManager _artifactManager;
    private readonly RuntimeDiagnostics _diagnostics;

    private readonly Channel<RawEventItem> _channel;
    private readonly List<NormalizedEvent> _events = new();
    private readonly Dictionary<string, NormalizedEvent> _coalescedIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _eventsLock = new();
    private readonly Task _consumerTask;

    private long _eventIdSeq;
    private long _rawEventsEnqueued;
    private long _totalEvents;
    private long _filteredEvents;
    private long _coalescedEvents;
    private long _truncatedEvents;
    private bool _completed;

    public event Action<NormalizedEvent>? LiveEvent;

    public long RawEventsEnqueued => Interlocked.Read(ref _rawEventsEnqueued);
    public long TotalEvents => Interlocked.Read(ref _totalEvents);
    public long FilteredEvents => Interlocked.Read(ref _filteredEvents);
    public long CoalescedEvents => Interlocked.Read(ref _coalescedEvents);
    public long TruncatedEvents => Interlocked.Read(ref _truncatedEvents);

    public EventPipeline(
        MonitorConfig config,
        ProcessTracker processTracker,
        FileTracker fileTracker,
        RegistryTracker registryTracker,
        NetworkTracker networkTracker,
        CorrelationEngine correlationEngine,
        ArtifactManager artifactManager,
        RuntimeDiagnostics diagnostics)
    {
        _config = config;
        _processTracker = processTracker;
        _fileTracker = fileTracker;
        _registryTracker = registryTracker;
        _networkTracker = networkTracker;
        _correlationEngine = correlationEngine;
        _artifactManager = artifactManager;
        _diagnostics = diagnostics;

        _diagnostics.QueueCapacity = config.EventQueueCapacity;

        _channel = Channel.CreateBounded<RawEventItem>(new BoundedChannelOptions(config.EventQueueCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false
        });

        _consumerTask = Task.Run(ConsumeLoopAsync);
    }

    public bool TryEnqueue(RawEventItem item)
    {
        if (_completed) return false;

        if (_channel.Writer.TryWrite(item))
        {
            Interlocked.Increment(ref _rawEventsEnqueued);
            int depth = _channel.Reader.CanCount
                ? Math.Clamp(_channel.Reader.Count, 0, _config.EventQueueCapacity)
                : 0;
            _diagnostics.UpdateQueueDepth(depth);
            _diagnostics.IncrementProviderEvent(item.Provider);
            return true;
        }

        _diagnostics.IncrementDroppedEvents();
        return false;
    }

    public async Task CompleteAndDrainAsync(TimeSpan? timeout = null)
    {
        if (_completed) return;
        _completed = true;
        _channel.Writer.TryComplete();

        try
        {
            await _consumerTask.WaitAsync(timeout ?? TimeSpan.FromSeconds(15)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            _diagnostics.AddWarning("EventPipeline drain timed out; some queued events may not be processed.");
        }
        catch { }
    }

    public List<NormalizedEvent> GetEventsSnapshot()
    {
        lock (_eventsLock)
        {
            return _events.ToList();
        }
    }

    private async Task ConsumeLoopAsync()
    {
        long processedSinceSample = 0;

        await foreach (var raw in _channel.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            long startTicks = Stopwatch.GetTimestamp();

            try
            {
                ProcessSingleEvent(raw);
            }
            catch (Exception ex)
            {
                _diagnostics.AddProcessingError($"{raw.Provider}/{raw.EventName}: {ex.Message}");
            }

            long elapsed = Stopwatch.GetTimestamp() - startTicks;
            _diagnostics.RecordProcessingLatency(elapsed);

            processedSinceSample++;
            if ((processedSinceSample & 0x3FF) == 0)
                _diagnostics.SampleMemory();
        }

        _diagnostics.SampleMemory();
    }

    private void ProcessSingleEvent(RawEventItem raw)
    {
        var proc = _processTracker.ResolveProcess(raw.ProcessId, raw.TimestampUtc);
        if (proc == null)
        {
            // If it's a Process:Start already registered, resolve via details
            if (raw.Details.TryGetValue("ProcessInstanceId", out var instObj) && instObj is string instId)
                proc = _processTracker.GetByInstanceId(instId);

            if (proc == null)
            {
                Interlocked.Increment(ref _filteredEvents);
                return;
            }
        }

        string? filterTarget = GetFilterTarget(raw);
        if (EventFilter.ShouldFilterEvent(raw, proc.Name, filterTarget, _config))
        {
            Interlocked.Increment(ref _filteredEvents);
            return;
        }

        // Internal file correlation signals: update FileTracker first, then suppress from Events[] unless FilterLevel.None
        if (raw.Category == EventCategory.FileSystem &&
            raw.EventType is "File:OperationEnd" or "File:FileKeyName" &&
            _config.EnableFilter && _config.FilterLevel != FilterLevel.None)
        {
            HandleFileCategory(raw, proc);
            Interlocked.Increment(ref _filteredEvents);
            return;
        }

        long eventId = Interlocked.Increment(ref _eventIdSeq);
        Interlocked.Increment(ref _totalEvents);
        proc.EventCount++;

        FileActivityRecord? fileAct = null;
        RegistryActivityRecord? regAct = null;
        NetworkActivityRecord? netAct = null;
        DnsActivityRecord? dnsAct = null;

        switch (raw.Category)
        {
            case EventCategory.FileSystem:
                fileAct = HandleFileCategory(raw, proc);
                break;
            case EventCategory.Registry:
                regAct = HandleRegistryCategory(raw, proc);
                break;
            case EventCategory.Network:
                netAct = HandleNetworkCategory(raw, proc);
                break;
            case EventCategory.Dns:
                dnsAct = HandleDnsCategory(raw, proc);
                break;
            case EventCategory.Module:
                if (raw.Details.TryGetValue("FilePath", out var modPathObj) && modPathObj is string modPath)
                {
                    string normMod = WindowsNative.NormalizeNtPath(modPath);
                    raw.Details["FilePath"] = normMod;
                    if (!string.IsNullOrEmpty(normMod))
                        _artifactManager.RequestCapture(normMod, proc.Pid, proc.InstanceId, raw.EventType, raw.TimestampUtc);
                }
                break;
        }

        string? coalesceKey = GetCoalesceKey(raw, proc.InstanceId, fileAct, regAct, netAct, filterTarget);
        if (coalesceKey != null && _config.CoalesceEvents && _config.EnableFilter && _config.FilterLevel != FilterLevel.None)
        {
            lock (_eventsLock)
            {
                if (_coalescedIndex.TryGetValue(coalesceKey, out var existing))
                {
                    int nextCount = existing.Details.TryGetValue("RepeatCount", out var rcObj) && rcObj is int rc
                        ? rc + 1
                        : 2;
                    existing.Details["RepeatCount"] = nextCount;
                    existing.Details["LastSeenUtc"] = raw.TimestampUtc;
                    Interlocked.Increment(ref _coalescedEvents);
                    return;
                }
            }
        }

        string? status = raw.Status;
        if (string.IsNullOrEmpty(status) && raw.NtStatus.HasValue)
            status = $"0x{raw.NtStatus.Value:X8}";

        var normalized = new NormalizedEvent
        {
            EventId = eventId,
            TimestampUtc = raw.TimestampUtc,
            Provider = raw.Provider,
            EventName = raw.EventName,
            EventType = raw.EventType,
            ProcessId = proc.Pid,
            ProcessInstanceId = proc.InstanceId,
            ThreadId = raw.ThreadId,
            ActivityId = raw.ActivityId != Guid.Empty ? raw.ActivityId.ToString("D") : null,
            RelatedActivityId = raw.RelatedActivityId != Guid.Empty ? raw.RelatedActivityId.ToString("D") : null,
            Category = raw.Category.ToString(),
            SourceKind = raw.SourceKind.ToString(),
            Status = status,
            Details = raw.Details
        };

        _correlationEngine.OnNormalizedEvent(normalized, fileAct, regAct, netAct, dnsAct);

        if (raw.EventType == "Process:Start" &&
            !string.IsNullOrEmpty(proc.ParentInstanceId))
        {
            var parentProc = _processTracker.GetByInstanceId(proc.ParentInstanceId);
            if (parentProc != null)
                _correlationEngine.RecordProcessSpawnCorrelation(parentProc, proc, eventId);
        }

        if (_config.IncludeEventsInReport)
        {
            lock (_eventsLock)
            {
                if (_events.Count < _config.MaxEventsInReport)
                {
                    _events.Add(normalized);
                    if (coalesceKey != null && _config.CoalesceEvents && _config.EnableFilter && _config.FilterLevel != FilterLevel.None)
                        _coalescedIndex[coalesceKey] = normalized;
                }
                else
                {
                    Interlocked.Increment(ref _truncatedEvents);
                }
            }
        }

        LiveEvent?.Invoke(normalized);
    }

    private static string? GetCoalesceKey(
        RawEventItem raw,
        string procInstanceId,
        FileActivityRecord? fileAct,
        RegistryActivityRecord? regAct,
        NetworkActivityRecord? netAct,
        string? filterTarget)
    {
        return raw.Category switch
        {
            EventCategory.FileSystem => $"{procInstanceId}|{raw.EventType}|{fileAct?.CurrentPath ?? filterTarget ?? ""}",
            EventCategory.Registry => $"{procInstanceId}|{raw.EventType}|{regAct?.NormalizedPath ?? filterTarget ?? ""}",
            EventCategory.Memory => $"{procInstanceId}|{raw.EventType}",
            EventCategory.Ipc => $"{procInstanceId}|{raw.EventType}",
            EventCategory.Network when raw.EventType is "Net:TCP_Send" or "Net:TCP_Receive" or "Net:UDP_Send" or "Net:UDP_Receive"
                => $"{procInstanceId}|{raw.EventType}|{netAct?.RemoteIp}:{netAct?.RemotePort}",
            _ => null
        };
    }

    private FileActivityRecord? HandleFileCategory(RawEventItem raw, ProcessInfo proc)
    {
        raw.Details.TryGetValue("Operation", out var opObj);
        raw.Details.TryGetValue("FilePath", out var pathObj);
        raw.Details.TryGetValue("NewPath", out var newPathObj);
        raw.Details.TryGetValue("FileObject", out var objPtrObj);
        raw.Details.TryGetValue("FileKey", out var keyPtrObj);
        raw.Details.TryGetValue("IoSize", out var sizeObj);
        raw.Details.TryGetValue("IrpPtr", out var irpObj);

        string op = opObj as string ?? raw.EventName;
        string? path = pathObj as string;
        string? newPath = newPathObj as string;
        string? fileObject = objPtrObj as string;
        string? fileKey = keyPtrObj as string;
        string? irpPtr = irpObj as string;
        long ioSize = sizeObj is long l ? l : (sizeObj is int i ? i : 0L);

        string? ntStatusStr = raw.NtStatus.HasValue ? $"0x{raw.NtStatus.Value:X8}" : raw.Status;

        if (op == "FileKeyName")
        {
            _fileTracker.RegisterFileKeyPath(fileKey, path);
            return null;
        }

        if (op == "OperationEnd")
        {
            var (actId, durationMs) = _fileTracker.CompleteIrp(irpPtr, ntStatusStr, raw.TimestampUtc);
            if (durationMs.HasValue)
                raw.Details["OperationDurationMs"] = Math.Round(durationMs.Value, 4);
            if (!string.IsNullOrEmpty(actId))
                raw.Details["FileActivityId"] = actId;
            return null;
        }

        var rec = _fileTracker.RecordFileEvent(
            proc.InstanceId,
            proc.Pid,
            op,
            path,
            fileObject,
            fileKey,
            ioSize,
            ntStatusStr,
            raw.TimestampUtc,
            newPath,
            irpPtr);

        if (rec != null && !rec.CurrentPath.StartsWith("<FileObject:", StringComparison.Ordinal))
        {
            raw.Details["ResolvedPath"] = rec.CurrentPath;

            if (rec.CurrentPath.StartsWith(@"\Device\NamedPipe\", StringComparison.OrdinalIgnoreCase))
            {
                raw.Details["IsNamedPipe"] = true;
            }
            else if (op is "Create" or "CreateNew" or "Write" or "Rename" or "SetInfo")
            {
                _artifactManager.RequestCapture(rec.CurrentPath, proc.Pid, proc.InstanceId, raw.EventType, raw.TimestampUtc);
            }
        }

        return rec;
    }

    private RegistryActivityRecord? HandleRegistryCategory(RawEventItem raw, ProcessInfo proc)
    {
        raw.Details.TryGetValue("Operation", out var opObj);
        raw.Details.TryGetValue("KeyPath", out var keyPathObj);
        raw.Details.TryGetValue("KeyHandle", out var handleObj);
        raw.Details.TryGetValue("ValueName", out var valNameObj);
        raw.Details.TryGetValue("ValueType", out var valTypeObj);
        raw.Details.TryGetValue("ValueData", out var valDataObj);

        string op = opObj as string ?? raw.EventName;
        string? rawPath = keyPathObj as string;
        string? keyHandle = handleObj as string;
        string? valueName = valNameObj as string;
        string? valueType = valTypeObj as string;
        string? valueData = valDataObj as string;

        var rec = _registryTracker.RecordRegistryEvent(
            proc.InstanceId,
            proc.Pid,
            op,
            rawPath,
            keyHandle,
            valueName,
            valueType,
            valueData,
            raw.Status ?? (raw.NtStatus.HasValue ? $"0x{raw.NtStatus.Value:X8}" : null),
            raw.TimestampUtc);

        if (rec != null)
            raw.Details["NormalizedPath"] = rec.NormalizedPath;

        return rec;
    }

    private NetworkActivityRecord? HandleNetworkCategory(RawEventItem raw, ProcessInfo proc)
    {
        raw.Details.TryGetValue("Protocol", out var protoObj);
        raw.Details.TryGetValue("Operation", out var opObj);
        raw.Details.TryGetValue("LocalIp", out var lIpObj);
        raw.Details.TryGetValue("LocalPort", out var lPortObj);
        raw.Details.TryGetValue("RemoteIp", out var rIpObj);
        raw.Details.TryGetValue("RemotePort", out var rPortObj);
        raw.Details.TryGetValue("Bytes", out var bytesObj);
        raw.Details.TryGetValue("Direction", out var dirObj);

        string protocol = protoObj as string ?? "TCP";
        string op = opObj as string ?? "Connect";
        string localIp = lIpObj as string ?? "0.0.0.0";
        int localPort = lPortObj is int lp ? lp : 0;
        string remoteIp = rIpObj as string ?? "";
        int remotePort = rPortObj is int rp ? rp : 0;
        long bytes = bytesObj is long b ? b : (bytesObj is int bi ? bi : 0);

        if (string.IsNullOrEmpty(remoteIp))
            return null;

        var rec = _networkTracker.RecordNetworkEvent(
            proc.InstanceId,
            proc.Pid,
            proc.Name,
            protocol,
            op,
            localIp,
            localPort,
            remoteIp,
            remotePort,
            bytes,
            raw.TimestampUtc,
            dirObj as string);

        if (!string.IsNullOrEmpty(rec.ResolvedDomain))
            raw.Details["ResolvedDomain"] = rec.ResolvedDomain;

        return rec;
    }

    private DnsActivityRecord? HandleDnsCategory(RawEventItem raw, ProcessInfo proc)
    {
        raw.Details.TryGetValue("QueryName", out var qNameObj);
        raw.Details.TryGetValue("QueryType", out var qTypeObj);
        raw.Details.TryGetValue("ResolvedIps", out var ipsObj);

        string? queryName = qNameObj as string;
        if (string.IsNullOrWhiteSpace(queryName))
            return null;

        var ips = ipsObj as IReadOnlyList<string> ?? Array.Empty<string>();
        return _networkTracker.RecordDns(
            proc.InstanceId,
            proc.Pid,
            queryName,
            qTypeObj as string,
            ips,
            raw.Status,
            raw.TimestampUtc);
    }

    private static string? GetFilterTarget(RawEventItem raw)
    {
        if (raw.Details.TryGetValue("FilePath", out var fp) && fp is string fps && !string.IsNullOrEmpty(fps))
            return WindowsNative.NormalizeNtPath(fps);
        if (raw.Details.TryGetValue("KeyPath", out var kp) && kp is string kps && !string.IsNullOrEmpty(kps))
            return kps;
        return null;
    }

    public async ValueTask DisposeAsync()
    {
        await CompleteAndDrainAsync().ConfigureAwait(false);
    }
}
