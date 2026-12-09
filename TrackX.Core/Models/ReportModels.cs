namespace TrackX.Core.Models;

public sealed class ReportRoot
{
    public string SchemaVersion { get; set; } = "2.0";
    public ToolInfo Tool { get; set; } = new();
    public SessionInfo Session { get; set; } = new();
    public TargetInfo? Target { get; set; }
    public StatisticsInfo Statistics { get; set; } = new();
    public List<ProcessInfo> Processes { get; set; } = new();
    public List<ProcessTreeNode> ProcessTree { get; set; } = new();
    public List<NormalizedEvent> Events { get; set; } = new();
    public List<FileActivityRecord> FileActivities { get; set; } = new();
    public List<RegistryActivityRecord> RegistryActivities { get; set; } = new();
    public List<NetworkActivityRecord> NetworkActivities { get; set; } = new();
    public List<DnsActivityRecord> DnsActivities { get; set; } = new();
    public List<CorrelationRecord> Correlations { get; set; } = new();
    public List<ArtifactRecord> Artifacts { get; set; } = new();
    public DiagnosticsInfo Diagnostics { get; set; } = new();
}

public sealed class ToolInfo
{
    public string Name { get; set; } = "TrackX";
    public string Version { get; set; } = "2.2.0";
    public string Runtime { get; set; } = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription;
    public string OsVersion { get; set; } = Environment.OSVersion.VersionString;
}

public sealed class SessionInfo
{
    public string Id { get; set; } = string.Empty;
    public DateTime StartTimeUtc { get; set; }
    public DateTime EndTimeUtc { get; set; }
    public double DurationMs => Math.Max(0, (EndTimeUtc - StartTimeUtc).TotalMilliseconds);
    public bool IsElevated { get; set; }
    public string PrivilegeMode { get; set; } = "StandardUser";
    public string Mode { get; set; } = "Launch";
    public int? AttachedPid { get; set; }
    public List<string> EnabledCategories { get; set; } = new();
    public List<string> ModeCapabilities { get; set; } = new();
}

public sealed class TargetInfo
{
    public string Path { get; set; } = string.Empty;
    public string? Arguments { get; set; }
    public string? Sha256 { get; set; }
    public long SizeBytes { get; set; }
    public DateTime? CreatedTimeUtc { get; set; }
    public DateTime? ModifiedTimeUtc { get; set; }
    public string Owner { get; set; } = "Unknown";
    public string Permissions { get; set; } = "Unknown";
}

public sealed class StatisticsInfo
{
    public int TotalProcesses { get; set; }
    public long RawEventsEnqueued { get; set; }
    public long TotalEvents { get; set; }
    public int EventsInReport { get; set; }
    public long FilteredEvents { get; set; }
    public long CoalescedEvents { get; set; }
    public long TruncatedEvents { get; set; }
    public long LostEvents { get; set; }
    public long DroppedEvents { get; set; }
    public bool IsTraceComplete { get; set; } = true;
    public int TotalFiles { get; set; }
    public int TotalRegistryActivities { get; set; }
    public int TotalConnections { get; set; }
    public int TotalDnsQueries { get; set; }
    public int TotalCorrelations { get; set; }
    public int TotalArtifactsCollected { get; set; }
    public int TotalArtifactsDeleted { get; set; }
    public int TotalArtifactsSkipped { get; set; }
    public int TotalArtifactsLocked { get; set; }
    public int TotalArtifactsFailed { get; set; }
    public Dictionary<string, int> ArtifactStatusBreakdown { get; set; } = new();
}

public sealed class DiagnosticsInfo
{
    public string EtwSessionStatus { get; set; } = "NotStarted";
    public List<string> ActiveProviders { get; set; } = new();
    public Dictionary<string, long> EventCountPerProvider { get; set; } = new();
    public long LostEventCount { get; set; }
    public long DroppedEventCount { get; set; }
    public int BufferSizeMb { get; set; }
    public int QueueCapacity { get; set; }
    public int PeakQueueDepth { get; set; }
    public long PeakMemoryBytes { get; set; }
    public double AverageProcessingLatencyMs { get; set; }
    public double MaxProcessingLatencyMs { get; set; }
    public List<string> ProviderErrors { get; set; } = new();
    public List<string> ProcessingErrors { get; set; } = new();
    public List<string> FileCollectionErrors { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}
