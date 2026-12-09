using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using TrackX.Core.Models;
using TrackX.Core.Native;

namespace TrackX.Core.Reporting;

public static class ReportWriter
{
    public static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static TargetInfo? BuildTargetInfo(string? exePath, string? arguments)
    {
        if (string.IsNullOrWhiteSpace(exePath))
            return null;

        string fullPath;
        try { fullPath = Path.GetFullPath(exePath); }
        catch { fullPath = exePath; }

        var info = new TargetInfo
        {
            Path = fullPath,
            Arguments = string.IsNullOrWhiteSpace(arguments) ? null : arguments
        };

        try
        {
            if (File.Exists(fullPath))
            {
                var fi = new FileInfo(fullPath);
                info.SizeBytes = fi.Length;
                info.CreatedTimeUtc = fi.CreationTimeUtc;
                info.ModifiedTimeUtc = fi.LastWriteTimeUtc;
                info.Sha256 = WindowsNative.ComputeFileSha256(fullPath);

                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    var fs = fi.GetAccessControl();
                    info.Owner = fs.GetOwner(typeof(NTAccount))?.ToString() ?? "Unknown";
                    info.Permissions = fs.GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                }
            }
        }
        catch
        {
            info.Permissions = "Access Denied";
        }

        return info;
    }

    public static async Task WriteAtomicAsync(string outputPath, ReportRoot report, CancellationToken cancellationToken = default)
    {
        string fullPath = Path.GetFullPath(outputPath);
        string? dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        string tempPath = fullPath + $".tmp.{Guid.NewGuid():N}";
        try
        {
            await using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536, useAsync: true))
            {
                await JsonSerializer.SerializeAsync(fs, report, SerializerOptions, cancellationToken).ConfigureAwait(false);
                await fs.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempPath, fullPath, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            throw;
        }
    }

    public static string DetectSchemaVersion(string jsonContent)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonContent);
            if (doc.RootElement.TryGetProperty("SchemaVersion", out var ver) &&
                ver.ValueKind == JsonValueKind.String)
            {
                return ver.GetString() ?? "2.0";
            }
            if (doc.RootElement.TryGetProperty("TargetMetadata", out _))
            {
                return "1.0";
            }
        }
        catch
        {
            return "Invalid";
        }
        return "Unknown";
    }

    public static ReportRoot MigrateV1ToV2(string v1Json)
    {
        using var doc = JsonDocument.Parse(v1Json);
        var root = doc.RootElement;

        var report = new ReportRoot
        {
            SchemaVersion = "2.0",
            Tool = new ToolInfo { Name = "TrackX", Version = "2.0.0 (Migrated from 1.0)" }
        };

        DateTime startUtc = root.TryGetProperty("StartTime", out var st) && st.TryGetDateTime(out var dtStart)
            ? dtStart.ToUniversalTime()
            : DateTime.UtcNow;
        DateTime endUtc = root.TryGetProperty("EndTime", out var et) && et.TryGetDateTime(out var dtEnd)
            ? dtEnd.ToUniversalTime()
            : startUtc;

        report.Session = new SessionInfo
        {
            Id = "migrated-v1-" + Guid.NewGuid().ToString("N")[..8],
            StartTimeUtc = startUtc,
            EndTimeUtc = endUtc,
            Mode = "MigratedV1"
        };

        if (root.TryGetProperty("TargetMetadata", out var tm) && tm.ValueKind == JsonValueKind.Object)
        {
            report.Target = new TargetInfo
            {
                Path = tm.TryGetProperty("Path", out var p) ? p.GetString() ?? "" : "",
                SizeBytes = tm.TryGetProperty("SizeBytes", out var sb) && sb.TryGetInt64(out var sbl) ? sbl : 0,
                Owner = tm.TryGetProperty("Owner", out var ow) ? ow.GetString() ?? "Unknown" : "Unknown",
                Permissions = tm.TryGetProperty("Permissions", out var perm) ? perm.GetString() ?? "Unknown" : "Unknown"
            };
        }

        long eventSeq = 0;
        if (root.TryGetProperty("Processes", out var procs) && procs.ValueKind == JsonValueKind.Array)
        {
            int procSeq = 0;
            foreach (var pEl in procs.EnumerateArray())
            {
                procSeq++;
                int pid = pEl.TryGetProperty("Pid", out var pidEl) && pidEl.TryGetInt32(out var pidVal) ? pidVal : 0;
                int ppid = pEl.TryGetProperty("ParentPid", out var ppidEl) && ppidEl.TryGetInt32(out var ppidVal) ? ppidVal : 0;
                string instId = $"p{pid}_m{procSeq}";
                DateTime pStart = pEl.TryGetProperty("StartTime", out var pst) && pst.TryGetDateTime(out var pstDt)
                    ? pstDt.ToUniversalTime()
                    : startUtc;

                var procInfo = new ProcessInfo
                {
                    InstanceId = instId,
                    Pid = pid,
                    ParentPid = ppid,
                    Name = pEl.TryGetProperty("Name", out var nm) ? nm.GetString() ?? "" : "",
                    CommandLine = pEl.TryGetProperty("CommandLine", out var cl) ? cl.GetString() ?? "" : "",
                    StartTimeUtc = pStart
                };

                if (pEl.TryGetProperty("Actions", out var acts) && acts.ValueKind == JsonValueKind.Array)
                {
                    foreach (var aEl in acts.EnumerateArray())
                    {
                        eventSeq++;
                        procInfo.EventCount++;
                        string type = aEl.TryGetProperty("Type", out var tEl) ? tEl.GetString() ?? "Unknown" : "Unknown";
                        int count = aEl.TryGetProperty("Count", out var cEl) && cEl.TryGetInt32(out var cv) ? cv : 1;
                        object? detail = aEl.TryGetProperty("Detail", out var dEl) ? dEl.Clone() : null;

                        report.Events.Add(new NormalizedEvent
                        {
                            EventId = eventSeq,
                            TimestampUtc = pStart,
                            Provider = "TrackX-v1",
                            EventName = type,
                            EventType = type,
                            ProcessId = pid,
                            ProcessInstanceId = instId,
                            Category = "Migrated",
                            SourceKind = "MigratedV1",
                            Details = new Dictionary<string, object?>
                            {
                                ["Count"] = count,
                                ["Detail"] = detail
                            }
                        });
                    }
                }

                report.Processes.Add(procInfo);
            }
        }

        report.Statistics = new StatisticsInfo
        {
            TotalProcesses = report.Processes.Count,
            TotalEvents = report.Events.Count
        };
        report.Diagnostics = new DiagnosticsInfo
        {
            EtwSessionStatus = "MigratedFromV1"
        };

        return report;
    }
}
