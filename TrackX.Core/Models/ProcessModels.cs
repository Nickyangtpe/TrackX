using System.Text.Json.Serialization;

namespace TrackX.Core.Models;

public enum RelationshipConfidence
{
    Confirmed,
    High,
    Estimated,
    Unknown
}

public sealed class ProcessInfo
{
    public string InstanceId { get; set; } = string.Empty;
    public int Pid { get; set; }
    public int ParentPid { get; set; }
    public string? ParentInstanceId { get; set; }
    public string ParentRelationshipStatus { get; set; } = "Unknown";

    public string Name { get; set; } = string.Empty;
    public string ImagePath { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public string? WorkingDirectory { get; set; }
    public string? Architecture { get; set; }
    public string? User { get; set; }
    public string? Sid { get; set; }
    public int? SessionId { get; set; }
    public string? IntegrityLevel { get; set; }
    public bool? IsElevated { get; set; }
    public string? ImageSha256 { get; set; }

    public DateTime StartTimeUtc { get; set; }
    public DateTime? ExitTimeUtc { get; set; }
    public int? ExitCode { get; set; }
    public double? LifetimeMs => ExitTimeUtc.HasValue
        ? Math.Max(0, (ExitTimeUtc.Value - StartTimeUtc).TotalMilliseconds)
        : null;

    public bool IsTargetRoot { get; set; }
    public bool HasExited { get; set; }
    public long EventCount { get; set; }
    public Dictionary<string, string>? EnvironmentMetadata { get; set; }
    public List<string> ChildInstanceIds { get; set; } = new();

    [JsonIgnore]
    public long StartTimeTicks => StartTimeUtc.Ticks;
}

public sealed class ProcessTreeNode
{
    public string InstanceId { get; set; } = string.Empty;
    public int Pid { get; set; }
    public string Name { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public DateTime StartTimeUtc { get; set; }
    public DateTime? ExitTimeUtc { get; set; }
    public int? ExitCode { get; set; }
    public List<ProcessTreeNode> Children { get; set; } = new();
}
