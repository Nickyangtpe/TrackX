using TrackX.Core.Models;

namespace TrackX.Core.ETW;

public sealed record EtwProviderDescriptor(
    string Name,
    Guid Guid,
    string Category,
    string Description,
    Func<MonitorConfig, bool> IsEnabled);

public static class ProviderRegistry
{
    public static IReadOnlyList<EtwProviderDescriptor> Providers { get; } = new List<EtwProviderDescriptor>
    {
        new("Microsoft-Windows-DNS-Client",
            new Guid("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D"),
            "Dns",
            "DNS queries, responses, and resolution status",
            c => c.EnableNetwork),

        new("Microsoft-Windows-WinINet",
            new Guid("43D1A55C-76D6-4F7E-995C-64C711E5CAFE"),
            "Network",
            "WinINet HTTP/HTTPS client requests",
            c => c.EnableNetwork),

        new("Microsoft-Windows-WinHTTP",
            new Guid("7D44233D-3055-4B9C-BA64-0D47CA40A232"),
            "Network",
            "WinHTTP client requests and headers",
            c => c.EnableNetwork),

        new("Microsoft-Windows-HttpService",
            new Guid("DD5EF90A-6398-47A4-AD34-4DCECDEF795F"),
            "Network",
            "HTTP.sys request parsing and server/client URLs",
            c => c.EnableNetwork),

        new("System.Net.Http",
            new Guid("bdd9a83e-1929-5482-0d73-2edc5e1e7ef0"),
            "Network",
            ".NET HttpClient request telemetry",
            c => c.EnableNetwork),

        new("System.Net.Sockets",
            new Guid("a9f9e4e4-0cf5-5005-b530-3d667cf2e3ca"),
            "Network",
            ".NET Socket activity",
            c => c.EnableNetwork),

        new("Schannel",
            new Guid("1F678132-5938-4686-9FDC-C8FF68F15C85"),
            "Network",
            "TLS/SSL Schannel handshake target server names",
            c => c.EnableNetwork),

        new("Microsoft-Windows-WMI-Activity",
            new Guid("1418ef04-b0b4-4623-bf7e-d74ab47bbdaa"),
            "Ipc",
            "WMI queries and operations",
            c => c.EnableAlpc || c.Paranoid),

        new("Microsoft-Windows-RPC",
            new Guid("6ad52b32-d609-4a9e-aece-9560b74306e2"),
            "Ipc",
            "RPC client/server interface calls",
            c => c.EnableAlpc || c.Paranoid),

        new("Microsoft-Windows-Antimalware-Scan-Interface",
            new Guid("2A576553-F74E-4F34-9914-FC18D87291EA"),
            "Security",
            "AMSI scan metadata (AppName, ContentName, ScanResult, Hash)",
            c => c.EnableSecurity || c.Paranoid),

        new("Microsoft-Windows-PowerShell",
            new Guid("A0C1853B-5C40-4B15-8766-3CF1C58F985A"),
            "PowerShell",
            "PowerShell script block (4104), module/pipeline (4103), command execution (7937)",
            c => c.EnablePowerShell || c.Paranoid),

        new("Microsoft-Windows-Services",
            new Guid("555908d1-a6d7-4695-8e1e-26931d2012f4"),
            "Service",
            "Service Control Manager service start/stop/create events",
            c => c.EnableServices || c.Paranoid),

        new("Microsoft-Windows-TaskScheduler",
            new Guid("de7b24ea-73c8-4a09-985d-5bdadcfa9017"),
            "Service",
            "Windows Task Scheduler task registration and execution",
            c => c.EnableServices || c.Paranoid),

        new("Microsoft-Windows-Security-Auditing",
            new Guid("54849625-5478-4994-a5ba-3e3b0328c30d"),
            "Security",
            "Windows Security Auditing (requires SYSTEM/SeSecurityPrivilege on most systems)",
            c => c.EnableSecurity || c.Paranoid)
    };
}
