using TrackX.Core.Artifacts;
using TrackX.Core.Correlation;
using TrackX.Core.Diagnostics;
using TrackX.Core.Filtering;
using TrackX.Core.Models;
using TrackX.Core.Pipeline;
using TrackX.Core.Reporting;
using TrackX.Core.Tracking;
using Xunit;

namespace TrackX.Tests;

public class CorrelationAndPipelineTests
{
    [Fact]
    public async Task HighVolumeAndBackpressure_TracksDropsWithoutCrash()
    {
        var config = new MonitorConfig
        {
            EventQueueCapacity = 64,
            MaxEventsInReport = 5000
        };
        var procTracker = new ProcessTracker();
        var fileTracker = new FileTracker();
        var regTracker = new RegistryTracker();
        var netTracker = new NetworkTracker();
        var corr = new CorrelationEngine();
        var diag = new RuntimeDiagnostics();
        await using var artifacts = new ArtifactManager("");
        await using var pipeline = new EventPipeline(config, procTracker, fileTracker, regTracker, netTracker, corr, artifacts, diag);

        procTracker.RegisterRootProcess(100, 1, "stress.exe", @"C:\stress.exe", "stress.exe", null, DateTime.UtcNow);

        for (int i = 0; i < 10_000; i++)
        {
            pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = DateTime.UtcNow,
                Provider = "StressTest",
                EventName = "Synthetic",
                EventType = "System:Test",
                ProcessId = 100,
                Category = EventCategory.System,
                Details = new Dictionary<string, object?> { ["Index"] = i }
            });
        }

        await pipeline.CompleteAndDrainAsync(TimeSpan.FromSeconds(10));

        long processedPlusDropped = pipeline.TotalEvents + diag.DroppedEvents;
        Assert.Equal(10_000, processedPlusDropped);
        Assert.True(pipeline.GetEventsSnapshot().Count <= config.MaxEventsInReport);
        Assert.True(diag.ToDiagnosticsInfo(Array.Empty<string>()).PeakQueueDepth <= config.EventQueueCapacity);
    }

    [Fact]
    public void DropAndExecute_CorrelatesFileCreationAndChildSpawn()
    {
        var corr = new CorrelationEngine();
        var t0 = DateTime.UtcNow;

        var fileAct = new FileActivityRecord
        {
            FileActivityId = "file_1",
            ProcessInstanceId = "p100_1",
            ProcessId = 100,
            FileObject = "0x1234",
            CurrentPath = @"C:\Temp\dropped.exe",
            Operations = new List<string> { "Create", "Write" },
            WasCreated = true,
            WasModified = true
        };

        corr.OnNormalizedEvent(new NormalizedEvent
        {
            EventId = 1,
            TimestampUtc = t0,
            ProcessId = 100,
            ProcessInstanceId = "p100_1",
            EventType = "File:Create"
        }, fileActivity: fileAct);

        corr.OnNormalizedEvent(new NormalizedEvent
        {
            EventId = 2,
            TimestampUtc = t0.AddMilliseconds(50),
            ProcessId = 200,
            ProcessInstanceId = "p200_2",
            EventType = "Process:Start",
            Details = new Dictionary<string, object?>
            {
                ["ImagePath"] = @"C:\Temp\dropped.exe",
                ["ParentInstanceId"] = "p100_1"
            }
        });

        var all = corr.GetAllCorrelations();
        Assert.Contains(all, c => c.CorrelationType == "DropAndExecute" && c.Confidence == "Confirmed");
    }

    [Fact]
    public void EventFilter_PreservesUserTempDllsWhileFilteringSystemDlls()
    {
        Assert.True(EventFilter.IsNoisyFileEvent(@"C:\Windows\System32\kernel32.dll"));
        Assert.False(EventFilter.IsNoisyFileEvent(@"C:\Users\tester\AppData\Local\Temp\evil.dll"));
    }

    [Fact]
    public void OptionalFilters_StrictCustomPathsEventsAndProcessesWork()
    {
        var strictConfig = new MonitorConfig { FilterLevel = FilterLevel.Strict };

        Assert.True(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.FileSystem, EventType = "File:Read" }, "app.exe", @"C:\Temp\a.txt", strictConfig));
        Assert.True(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.Registry, EventType = "Registry:QueryValue" }, "app.exe", @"HKCU\Software\Test", strictConfig));
        Assert.False(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.FileSystem, EventType = "File:Create" }, "app.exe", @"C:\Temp\a.txt", strictConfig));
        Assert.False(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.Thread, EventType = "Thread:RemoteStart" }, "app.exe", null, strictConfig));

        var customConfig = new MonitorConfig
        {
            IncludePaths = new List<string> { @"C:\Users\*\Temp\*" },
            ExcludePaths = new List<string> { @"*.tmp" },
            ExcludeEvents = new List<string> { "Module:*" },
            ExcludeProcesses = new List<string> { "conhost.exe" }
        };

        // IncludePaths + ExcludePaths
        Assert.False(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.FileSystem, EventType = "File:Create" }, "app.exe", @"C:\Users\alice\Temp\payload.exe", customConfig));
        Assert.True(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.FileSystem, EventType = "File:Create" }, "app.exe", @"C:\Users\alice\Temp\cache.tmp", customConfig));
        Assert.True(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.FileSystem, EventType = "File:Create" }, "app.exe", @"C:\ProgramData\other.exe", customConfig));

        // ExcludeEvents wildcard
        Assert.True(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.Module, EventType = "Module:Load" }, "app.exe", null, customConfig));

        // ExcludeProcesses
        Assert.True(EventFilter.ShouldFilterEvent(new RawEventItem { Category = EventCategory.Process, EventType = "Process:Start" }, "conhost.exe", null, customConfig));
    }

    [Fact]
    public void MonitorConfig_ApplyOnlyCategories_EnablesOnlySpecified()
    {
        var config = new MonitorConfig();
        config.ApplyOnlyCategories(new[] { "process", "network" });

        Assert.True(config.EnableProcess);
        Assert.True(config.EnableNetwork);
        Assert.False(config.EnableFileSystem);
        Assert.False(config.EnableRegistry);
        Assert.False(config.EnableThreads);
        Assert.False(config.EnableModules);
    }

    [Fact]
    public async Task EventCoalescing_And_OperationEndSuppression_ReduceEventsWithoutDataLoss()
    {
        var config = new MonitorConfig { FilterLevel = FilterLevel.Standard, CoalesceEvents = true };
        var procTracker = new ProcessTracker();
        var fileTracker = new FileTracker();
        var regTracker = new RegistryTracker();
        var netTracker = new NetworkTracker();
        var corr = new CorrelationEngine();
        var diag = new RuntimeDiagnostics();
        await using var artifacts = new ArtifactManager("");
        await using var pipeline = new EventPipeline(config, procTracker, fileTracker, regTracker, netTracker, corr, artifacts, diag);

        procTracker.RegisterRootProcess(100, 1, "app.exe", @"C:\app.exe", "app.exe", null, DateTime.UtcNow);
        var t0 = DateTime.UtcNow;

        // 50 repeated File:Write events to same file + 10 OperationEnd events
        for (int i = 0; i < 50; i++)
        {
            pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = t0.AddMilliseconds(i),
                Provider = "Kernel-File",
                EventName = "FileIOWrite",
                EventType = "File:Write",
                ProcessId = 100,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "Write",
                    ["FilePath"] = @"C:\Temp\out.bin",
                    ["FileObject"] = "0xF1",
                    ["IoSize"] = 1024L,
                    ["IrpPtr"] = $"0xIRP{i}"
                }
            });
            pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = t0.AddMilliseconds(i + 0.5),
                Provider = "Kernel-File",
                EventName = "FileIOOperationEnd",
                EventType = "File:OperationEnd",
                ProcessId = 100,
                Category = EventCategory.FileSystem,
                NtStatus = 0,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "OperationEnd",
                    ["IrpPtr"] = $"0xIRP{i}"
                }
            });
        }

        await pipeline.CompleteAndDrainAsync(TimeSpan.FromSeconds(5));

        var events = pipeline.GetEventsSnapshot();
        Assert.Single(events);
        Assert.Equal(50, events[0].Details["RepeatCount"]);
        Assert.Equal(49, pipeline.CoalescedEvents);
        Assert.Equal(50, pipeline.FilteredEvents); // 50 OperationEnd suppressed
        Assert.Equal(pipeline.RawEventsEnqueued, pipeline.TotalEvents + pipeline.FilteredEvents);

        var files = fileTracker.GetAllActivities();
        Assert.Single(files);
        Assert.Equal(50 * 1024L, files[0].TotalWriteBytes);
    }

    [Fact]
    public async Task ReportWriter_WritesAtomicValidJsonAndDetectsSchemaVersion()
    {
        string path = Path.Combine(Path.GetTempPath(), $"trackx_rep_{Guid.NewGuid():N}.json");
        try
        {
            var report = new ReportRoot
            {
                SchemaVersion = "2.0",
                Session = new SessionInfo
                {
                    Id = "test-session",
                    StartTimeUtc = DateTime.UtcNow,
                    EndTimeUtc = DateTime.UtcNow
                }
            };

            await ReportWriter.WriteAtomicAsync(path, report);
            string json = await File.ReadAllTextAsync(path);
            Assert.Equal("2.0", ReportWriter.DetectSchemaVersion(json));
            Assert.Equal("1.0", ReportWriter.DetectSchemaVersion("{\"TargetMetadata\": {}}"));
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    [Fact]
    public void MigrateV1ToV2_PreservesProcessesAndActions()
    {
        string v1Json = """
        {
          "StartTime": "2026-01-20T10:20:00Z",
          "EndTime": "2026-01-20T10:21:00Z",
          "TargetMetadata": { "Path": "C:\\test\\app.exe", "SizeBytes": 1234 },
          "Processes": [
            {
              "Pid": 1001,
              "ParentPid": 500,
              "Name": "app.exe",
              "CommandLine": "app.exe --run",
              "Actions": [
                { "Type": "API:CreateFile", "Detail": "C:\\Temp\\a.txt", "Count": 2 }
              ]
            }
          ]
        }
        """;

        var v2 = ReportWriter.MigrateV1ToV2(v1Json);
        Assert.Equal("2.0", v2.SchemaVersion);
        Assert.Equal("C:\\test\\app.exe", v2.Target?.Path);
        Assert.Single(v2.Processes);
        Assert.Single(v2.Events);
        Assert.Equal("API:CreateFile", v2.Events[0].EventType);
        Assert.Equal(1, v2.Statistics.TotalEvents);
    }
}
