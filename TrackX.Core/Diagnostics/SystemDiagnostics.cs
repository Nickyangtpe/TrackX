using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Tracing.Session;
using TrackX.Core.Native;

namespace TrackX.Core.Diagnostics;

public sealed class SystemDiagnosticCheck
{
    public string Name { get; init; } = string.Empty;
    public bool Passed { get; init; }
    public string Detail { get; init; } = string.Empty;
}

public static class SystemDiagnostics
{
    public static List<SystemDiagnosticCheck> RunChecks()
    {
        var checks = new List<SystemDiagnosticCheck>();

        bool isWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        checks.Add(new SystemDiagnosticCheck
        {
            Name = "Operating System",
            Passed = isWindows,
            Detail = $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})"
        });

        checks.Add(new SystemDiagnosticCheck
        {
            Name = ".NET Runtime",
            Passed = true,
            Detail = RuntimeInformation.FrameworkDescription
        });

        bool isAdmin = WindowsNative.IsAdministrator();
        checks.Add(new SystemDiagnosticCheck
        {
            Name = "Administrator Privileges",
            Passed = isAdmin,
            Detail = isAdmin
                ? "Running elevated (required for Kernel ETW & full Process/File/Registry/Network tracing)"
                : "NOT elevated. Kernel ETW session will fail without Administrator privileges."
        });

        if (isWindows)
        {
            bool etwSessionOk = false;
            string etwDetail;
            if (!isAdmin)
            {
                etwDetail = "Skipped kernel ETW session test (requires Administrator).";
            }
            else
            {
                string testName = "TrackX_Diag_" + Guid.NewGuid().ToString("N")[..8];
                try
                {
                    using var session = new TraceEventSession(testName);
                    session.Stop();
                    etwSessionOk = true;
                    etwDetail = "TraceEventSession created and stopped cleanly.";
                }
                catch (Exception ex)
                {
                    etwDetail = $"Failed to create ETW session: {ex.Message}";
                }
            }

            checks.Add(new SystemDiagnosticCheck
            {
                Name = "ETW Session Capability",
                Passed = etwSessionOk,
                Detail = etwDetail
            });
        }

        // Check active ETW sessions count
        if (isWindows && isAdmin)
        {
            try
            {
                var sessions = TraceEventSession.GetActiveSessionNames();
                checks.Add(new SystemDiagnosticCheck
                {
                    Name = "Active ETW Sessions",
                    Passed = sessions.Count < 60,
                    Detail = $"{sessions.Count} active ETW session(s) on system (Windows limit is typically 64)."
                });
            }
            catch (Exception ex)
            {
                checks.Add(new SystemDiagnosticCheck
                {
                    Name = "Active ETW Sessions",
                    Passed = false,
                    Detail = ex.Message
                });
            }
        }

        return checks;
    }
}
