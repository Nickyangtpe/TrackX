namespace TrackX.Core.Models;

public enum ExecutionMode
{
    Auto,
    Admin,
    User
}

public sealed class MonitorConfig
{
    public string ExePath { get; set; } = string.Empty;
    public string TargetArguments { get; set; } = string.Empty;
    public int? AttachPid { get; set; }
    public int? DurationSeconds { get; set; }
    public ExecutionMode Mode { get; set; } = ExecutionMode.Auto;

    public string OutputFile { get; set; } = "proc_report.json";
    public string ArtifactZipPath { get; set; } = string.Empty;
    public string OutputFormat { get; set; } = "json";

    public bool Verbose { get; set; }
    public bool Quiet { get; set; }
    public bool RunAsAdmin { get; set; }
    public bool NoElevate { get; set; }
    public bool ElevatedAttempt { get; set; }
    public bool EnableFilter { get; set; } = true;
    public bool Paranoid { get; set; }
    public bool FlushDnsOnStart { get; set; }

    // Category toggles
    public bool EnableProcess { get; set; } = true;
    public bool EnableFileSystem { get; set; } = true;
    public bool EnableRegistry { get; set; } = true;
    public bool EnableNetwork { get; set; } = true;
    public bool EnableThreads { get; set; } = true;
    public bool EnableModules { get; set; } = true;
    public bool EnableMemory { get; set; }
    public bool EnableAlpc { get; set; }
    public bool EnableMapView { get; set; }
    public bool EnableSecurity { get; set; }
    public bool EnablePowerShell { get; set; }
    public bool EnableServices { get; set; }

    // Commands
    public bool ShowHelp { get; set; }
    public bool ShowVersion { get; set; }
    public bool RunDiagnostics { get; set; }
    public bool ListProviders { get; set; }

    // Pipeline & Resource Limits
    public int EventQueueCapacity { get; set; } = 65536;
    public int EtwBufferSizeMb { get; set; } = 64;
    public int MaxEventsInReport { get; set; } = 500_000;
    public long MaxArtifactFileSizeBytes { get; set; } = 100L * 1024 * 1024;
    public long MaxTotalArtifactsBytes { get; set; } = 1024L * 1024 * 1024;

    public void EnableAllCategories()
    {
        EnableProcess = true;
        EnableFileSystem = true;
        EnableRegistry = true;
        EnableNetwork = true;
        EnableThreads = true;
        EnableModules = true;
        EnableMemory = true;
        EnableAlpc = true;
        EnableMapView = true;
        EnableSecurity = true;
        EnablePowerShell = true;
        EnableServices = true;
    }

    public void ApplyParanoidDefaults()
    {
        Paranoid = true;
        EnableAllCategories();
    }
}
