namespace TrackX.Core.Models;

public sealed class FileActivityRecord
{
    public string FileActivityId { get; set; } = string.Empty;
    public string ProcessInstanceId { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string? FileObject { get; set; }
    public string? FileKey { get; set; }
    public string CurrentPath { get; set; } = string.Empty;
    public List<string> PreviousPaths { get; set; } = new();
    public List<string> Operations { get; set; } = new();
    public long TotalReadBytes { get; set; }
    public long TotalWriteBytes { get; set; }
    public long? LastKnownSize { get; set; }
    public bool WasCreated { get; set; }
    public bool WasModified { get; set; }
    public bool WasRenamed { get; set; }
    public bool WasDeleted { get; set; }
    public string? LastNtStatus { get; set; }
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public int EventCount { get; set; }
}

public sealed class RegistryActivityRecord
{
    public string RegistryActivityId { get; set; } = string.Empty;
    public string ProcessInstanceId { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string NormalizedPath { get; set; } = string.Empty;
    public string RawPath { get; set; } = string.Empty;
    public string? RegistryView { get; set; }
    public string? ValueName { get; set; }
    public string? ValueType { get; set; }
    public string? ValueDataPreview { get; set; }
    public string Operation { get; set; } = string.Empty;
    public string? Status { get; set; }
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public int EventCount { get; set; }
}

public sealed class NetworkActivityRecord
{
    public string ConnectionId { get; set; } = string.Empty;
    public string ProcessInstanceId { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string Protocol { get; set; } = string.Empty;
    public string AddressFamily { get; set; } = string.Empty;
    public string LocalIp { get; set; } = string.Empty;
    public int LocalPort { get; set; }
    public string RemoteIp { get; set; } = string.Empty;
    public int RemotePort { get; set; }
    public string Direction { get; set; } = "Outbound";
    public string? ResolvedDomain { get; set; }
    public string DomainConfidence { get; set; } = "Unknown";
    public string? CorrelationNote { get; set; }
    public string State { get; set; } = "Observed";
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public int RetransmitCount { get; set; }
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public double? DurationMs { get; set; }
}

public sealed class DnsActivityRecord
{
    public string DnsId { get; set; } = string.Empty;
    public string ProcessInstanceId { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string QueryName { get; set; } = string.Empty;
    public string? QueryType { get; set; }
    public List<string> ResolvedIps { get; set; } = new();
    public string? Status { get; set; }
    public DateTime TimestampUtc { get; set; }
}

public sealed class CorrelationRecord
{
    public string CorrelationId { get; set; } = string.Empty;
    public string CorrelationType { get; set; } = string.Empty;
    public string Confidence { get; set; } = "Unknown";
    public string Summary { get; set; } = string.Empty;
    public string? ProcessInstanceId { get; set; }
    public int? ProcessId { get; set; }
    public List<long> EventIds { get; set; } = new();
    public List<string> EntityRefs { get; set; } = new();
    public DateTime StartTimeUtc { get; set; }
    public DateTime EndTimeUtc { get; set; }
}

public enum ArtifactStatus
{
    Collected,
    DeletedBeforeCapture,
    LockedTimeout,
    SkippedTooLarge,
    SkippedSystemOrNoisy,
    SkippedPathTraversal,
    SkippedBudgetExceeded,
    Failed
}

public sealed class ArtifactRecord
{
    public string ZipEntry { get; set; } = string.Empty;
    public string OriginalPath { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public string? Sha256 { get; set; }
    public int SourcePid { get; set; }
    public string? SourceProcessInstanceId { get; set; }
    public string EventType { get; set; } = string.Empty;
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public DateTime? CaptureTimeUtc { get; set; }
    public string Status { get; set; } = nameof(ArtifactStatus.Collected);
    public string? Error { get; set; }
}
