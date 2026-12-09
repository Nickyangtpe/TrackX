namespace TrackX.Core.Models;

public enum ExecutionMode
{
    Auto,
    Admin,
    User
}

public enum FilterLevel
{
    None,
    Standard,
    Strict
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
    public FilterLevel FilterLevel { get; set; } = FilterLevel.Standard;
    public bool CoalesceEvents { get; set; } = true;
    public bool IncludeEventsInReport { get; set; } = true;
    public bool Paranoid { get; set; }
    public bool FlushDnsOnStart { get; set; }

    // Custom optional filters
    public List<string> ExcludePaths { get; set; } = new();
    public List<string> IncludePaths { get; set; } = new();
    public List<string> ExcludeEvents { get; set; } = new();
    public List<string> ExcludeProcesses { get; set; } = new();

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
    public int EventQueueCapacity { get; set; } = 262_144;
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

    public void ApplyOnlyCategories(IEnumerable<string> categories)
    {
        EnableProcess = false;
        EnableFileSystem = false;
        EnableRegistry = false;
        EnableNetwork = false;
        EnableThreads = false;
        EnableModules = false;
        EnableMemory = false;
        EnableAlpc = false;
        EnableMapView = false;
        EnableSecurity = false;
        EnablePowerShell = false;
        EnableServices = false;

        foreach (var raw in categories)
        {
            switch (raw.Trim().ToLowerInvariant())
            {
                case "process":
                case "proc":
                    EnableProcess = true;
                    break;
                case "filesystem":
                case "file":
                case "files":
                case "fs":
                    EnableFileSystem = true;
                    break;
                case "registry":
                case "reg":
                    EnableRegistry = true;
                    break;
                case "network":
                case "net":
                case "dns":
                    EnableNetwork = true;
                    break;
                case "threads":
                case "thread":
                    EnableThreads = true;
                    break;
                case "modules":
                case "module":
                case "dll":
                    EnableModules = true;
                    break;
                case "memory":
                case "mem":
                    EnableMemory = true;
                    break;
                case "alpc":
                case "ipc":
                case "wmi":
                case "rpc":
                    EnableAlpc = true;
                    break;
                case "mapview":
                    EnableMapView = true;
                    break;
                case "security":
                case "amsi":
                    EnableSecurity = true;
                    break;
                case "powershell":
                case "ps":
                    EnablePowerShell = true;
                    break;
                case "services":
                case "service":
                    EnableServices = true;
                    break;
                default:
                    throw new ArgumentException($"Unknown category '{raw}' in --only.");
            }
        }
    }
}
