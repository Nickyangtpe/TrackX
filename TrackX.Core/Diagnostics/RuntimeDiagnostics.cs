using System.Collections.Concurrent;
using System.Diagnostics;
using TrackX.Core.Models;

namespace TrackX.Core.Diagnostics;

public sealed class RuntimeDiagnostics
{
    private readonly ConcurrentDictionary<string, long> _providerCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<string> _providerErrors = new();
    private readonly ConcurrentQueue<string> _processingErrors = new();
    private readonly ConcurrentQueue<string> _warnings = new();
    private readonly List<string> _activeProviders = new();
    private readonly object _activeLock = new();

    private long _lostEvents;
    private long _droppedEvents;
    private int _peakQueueDepth;
    private long _peakMemoryBytes;
    private long _totalLatencyTicks;
    private long _latencySamples;
    private long _maxLatencyTicks;

    public string EtwSessionStatus { get; set; } = "NotStarted";
    public int BufferSizeMb { get; set; }
    public int QueueCapacity { get; set; }

    public void AddActiveProvider(string name)
    {
        lock (_activeLock)
        {
            if (!_activeProviders.Contains(name))
                _activeProviders.Add(name);
        }
    }

    public void IncrementProviderEvent(string provider)
    {
        _providerCounts.AddOrUpdate(provider, 1, (_, c) => c + 1);
    }

    public void SetLostEvents(long count) => Interlocked.Exchange(ref _lostEvents, count);
    public void AddLostEvents(long delta) => Interlocked.Add(ref _lostEvents, delta);
    public void IncrementDroppedEvents() => Interlocked.Increment(ref _droppedEvents);

    public long LostEvents => Interlocked.Read(ref _lostEvents);
    public long DroppedEvents => Interlocked.Read(ref _droppedEvents);

    public void UpdateQueueDepth(int depth)
    {
        int current;
        while (depth > (current = Volatile.Read(ref _peakQueueDepth)))
        {
            if (Interlocked.CompareExchange(ref _peakQueueDepth, depth, current) == current)
                break;
        }
    }

    public void SampleMemory()
    {
        try
        {
            long ws = Environment.WorkingSet;
            long current;
            while (ws > (current = Volatile.Read(ref _peakMemoryBytes)))
            {
                if (Interlocked.CompareExchange(ref _peakMemoryBytes, ws, current) == current)
                    break;
            }
        }
        catch { }
    }

    public void RecordProcessingLatency(long elapsedStopwatchTicks)
    {
        Interlocked.Add(ref _totalLatencyTicks, elapsedStopwatchTicks);
        Interlocked.Increment(ref _latencySamples);

        long currentMax;
        while (elapsedStopwatchTicks > (currentMax = Volatile.Read(ref _maxLatencyTicks)))
        {
            if (Interlocked.CompareExchange(ref _maxLatencyTicks, elapsedStopwatchTicks, currentMax) == currentMax)
                break;
        }
    }

    public void AddProviderError(string msg)
    {
        if (_providerErrors.Count < 100) _providerErrors.Enqueue(msg);
    }

    public void AddProcessingError(string msg)
    {
        if (_processingErrors.Count < 100) _processingErrors.Enqueue(msg);
    }

    public void AddWarning(string msg)
    {
        if (_warnings.Count < 100) _warnings.Enqueue(msg);
    }

    public DiagnosticsInfo ToDiagnosticsInfo(IReadOnlyList<string> fileCollectionErrors)
    {
        SampleMemory();
        long samples = Interlocked.Read(ref _latencySamples);
        double avgMs = samples > 0
            ? (double)Interlocked.Read(ref _totalLatencyTicks) / samples * 1000.0 / Stopwatch.Frequency
            : 0;
        double maxMs = (double)Interlocked.Read(ref _maxLatencyTicks) * 1000.0 / Stopwatch.Frequency;

        List<string> activeCopy;
        lock (_activeLock) activeCopy = _activeProviders.ToList();

        return new DiagnosticsInfo
        {
            EtwSessionStatus = EtwSessionStatus,
            ActiveProviders = activeCopy,
            EventCountPerProvider = new Dictionary<string, long>(_providerCounts),
            LostEventCount = Interlocked.Read(ref _lostEvents),
            DroppedEventCount = Interlocked.Read(ref _droppedEvents),
            BufferSizeMb = BufferSizeMb,
            QueueCapacity = QueueCapacity,
            PeakQueueDepth = Volatile.Read(ref _peakQueueDepth),
            PeakMemoryBytes = Volatile.Read(ref _peakMemoryBytes),
            AverageProcessingLatencyMs = Math.Round(avgMs, 4),
            MaxProcessingLatencyMs = Math.Round(maxMs, 4),
            ProviderErrors = _providerErrors.ToList(),
            ProcessingErrors = _processingErrors.ToList(),
            FileCollectionErrors = fileCollectionErrors.ToList(),
            Warnings = _warnings.ToList()
        };
    }
}
