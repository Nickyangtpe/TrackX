namespace TrackX.Core.Models;

public enum EventCategory
{
    Process,
    Thread,
    Module,
    FileSystem,
    Registry,
    Network,
    Dns,
    Memory,
    Ipc,
    Security,
    PowerShell,
    Service,
    System
}

public enum EventSourceKind
{
    EtwNative,
    WindowsEventLog,
    SystemQuery,
    ProcessOutput
}

public sealed class EventCorrelationInfo
{
    public string? CorrelationId { get; set; }
    public string? ChainId { get; set; }
    public string Confidence { get; set; } = "Unknown";
    public string? RelatedEntityId { get; set; }
    public string? Note { get; set; }
}

public sealed class NormalizedEvent
{
    public long EventId { get; set; }
    public DateTime TimestampUtc { get; set; }
    public string Provider { get; set; } = string.Empty;
    public string EventName { get; set; } = string.Empty;
    public string EventType { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string ProcessInstanceId { get; set; } = string.Empty;
    public int ThreadId { get; set; }
    public string? ActivityId { get; set; }
    public string? RelatedActivityId { get; set; }
    public string Category { get; set; } = string.Empty;
    public string SourceKind { get; set; } = nameof(EventSourceKind.EtwNative);
    public string? Status { get; set; }
    public Dictionary<string, object?> Details { get; set; } = new();
    public EventCorrelationInfo? Correlation { get; set; }
}

public sealed class RawEventItem
{
    public DateTime TimestampUtc { get; init; }
    public string Provider { get; init; } = string.Empty;
    public string EventName { get; init; } = string.Empty;
    public string EventType { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public int ParentProcessId { get; init; }
    public int ThreadId { get; init; }
    public Guid ActivityId { get; init; }
    public Guid RelatedActivityId { get; init; }
    public EventCategory Category { get; init; }
    public EventSourceKind SourceKind { get; init; } = EventSourceKind.EtwNative;
    public string? Status { get; init; }
    public uint? NtStatus { get; init; }
    public Dictionary<string, object?> Details { get; init; } = new();
}
