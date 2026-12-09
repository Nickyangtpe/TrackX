using TrackX.Core.Diagnostics;
using TrackX.Core.Models;
using TrackX.Core.Native;
using TrackX.Core.Tracking;
using Xunit;

namespace TrackX.Tests;

public class EtwIntegrationTests
{
    [Fact]
    public void SystemDiagnostics_RunsWithoutException()
    {
        var checks = SystemDiagnostics.RunChecks();
        Assert.NotEmpty(checks);
        Assert.Contains(checks, c => c.Name == "Operating System" && c.Passed);
    }

    [Fact]
    public void WindowsNative_EnrichesCurrentProcessWithPebAndTokenMetadata()
    {
        var meta = WindowsNative.GetProcessMetadata(Environment.ProcessId);
        Assert.False(string.IsNullOrEmpty(meta.ImagePath));
        Assert.False(string.IsNullOrEmpty(meta.User));
        Assert.False(string.IsNullOrEmpty(meta.Sid));
        Assert.False(string.IsNullOrEmpty(meta.IntegrityLevel));
        Assert.NotNull(meta.IsElevated);
        Assert.False(string.IsNullOrEmpty(meta.WorkingDirectory));
        Assert.NotNull(meta.EnvironmentMetadata);
        Assert.True(meta.EnvironmentMetadata!.ContainsKey("_TotalEnvVars"));
    }

    [Fact]
    public void WindowsNative_GetProcessSnapshot_ContainsCurrentProcess()
    {
        var snap = WindowsNative.GetProcessSnapshot();
        Assert.Contains(snap, p => p.Pid == Environment.ProcessId);
    }

    [Fact]
    public async Task UserMode_RunsCleanlyAndReportsStandardUserPrivilegeMode()
    {
        string reportPath = Path.Combine(Path.GetTempPath(), $"trackx_user_{Guid.NewGuid():N}.json");
        try
        {
            var config = new MonitorConfig
            {
                ExePath = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                TargetArguments = "/c echo user_mode_ok",
                OutputFile = reportPath,
                Mode = ExecutionMode.User,
                DurationSeconds = 10
            };

            await using var engine = new ProcessMonitorEngine(config);
            var report = await engine.RunAsync();

            Assert.Equal("StandardUser (User-Space Fallback)", report.Session.PrivilegeMode);
            Assert.Equal("Disabled (StandardUser Mode)", report.Diagnostics.EtwSessionStatus);
            Assert.NotEmpty(report.Session.ModeCapabilities);
        }
        finally
        {
            try { File.Delete(reportPath); } catch { }
        }
    }

    [Fact]
    public async Task AdminMode_WhenNotElevated_ThrowsUnauthorizedAccess()
    {
        if (WindowsNative.IsAdministrator())
            return;

        var config = new MonitorConfig
        {
            ExePath = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            TargetArguments = "/c echo admin_test",
            Mode = ExecutionMode.Admin
        };

        await using var engine = new ProcessMonitorEngine(config);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => engine.RunAsync());
    }

    [Fact]
    public async Task EndToEnd_LaunchesProcessAndProducesReport20()
    {
        string reportPath = Path.Combine(Path.GetTempPath(), $"trackx_e2e_{Guid.NewGuid():N}.json");
        try
        {
            var config = new MonitorConfig
            {
                ExePath = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                TargetArguments = "/c echo trackx_integration_ok",
                OutputFile = reportPath,
                DurationSeconds = 10
            };

            await using var engine = new ProcessMonitorEngine(config);
            var report = await engine.RunAsync();

            Assert.Equal("2.0", report.SchemaVersion);
            Assert.NotNull(report.Target);
            Assert.False(string.IsNullOrEmpty(report.Target!.Sha256));
            Assert.True(report.Statistics.TotalProcesses >= 1);
            Assert.True(report.Statistics.TotalEvents >= 2);
            Assert.True(File.Exists(reportPath));

            // If running elevated, verify ETW actually captured kernel events
            if (WindowsNative.IsAdministrator())
            {
                Assert.Equal("StoppedCleanly", report.Diagnostics.EtwSessionStatus);
                Assert.NotEmpty(report.Diagnostics.ActiveProviders);
            }
        }
        finally
        {
            try { File.Delete(reportPath); } catch { }
        }
    }
}
