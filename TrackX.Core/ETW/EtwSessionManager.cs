using System.Net;
using System.Text.RegularExpressions;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using TrackX.Core.Diagnostics;
using TrackX.Core.Models;
using TrackX.Core.Native;
using TrackX.Core.Pipeline;
using TrackX.Core.Tracking;

namespace TrackX.Core.ETW;

public sealed class EtwSessionManager
{
    private readonly MonitorConfig _config;
    private readonly ProcessTracker _processTracker;
    private readonly EventPipeline _pipeline;
    private readonly RuntimeDiagnostics _diagnostics;

    private static readonly Guid DnsGuid = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");
    private static readonly Guid WinInetGuid = new("43D1A55C-76D6-4F7E-995C-64C711E5CAFE");
    private static readonly Guid WinHttpGuid = new("7D44233D-3055-4B9C-BA64-0D47CA40A232");
    private static readonly Guid HttpSysGuid = new("DD5EF90A-6398-47A4-AD34-4DCECDEF795F");
    private static readonly Guid DotNetHttpGuid = new("bdd9a83e-1929-5482-0d73-2edc5e1e7ef0");
    private static readonly Guid DotNetSocketsGuid = new("a9f9e4e4-0cf5-5005-b530-3d667cf2e3ca");
    private static readonly Guid SchannelGuid = new("1F678132-5938-4686-9FDC-C8FF68F15C85");
    private static readonly Guid WmiGuid = new("1418ef04-b0b4-4623-bf7e-d74ab47bbdaa");
    private static readonly Guid RpcGuid = new("6ad52b32-d609-4a9e-aece-9560b74306e2");
    private static readonly Guid AmsiGuid = new("2A576553-F74E-4F34-9914-FC18D87291EA");
    private static readonly Guid PowerShellGuid = new("A0C1853B-5C40-4B15-8766-3CF1C58F985A");
    private static readonly Guid ServicesGuid = new("555908d1-a6d7-4695-8e1e-26931d2012f4");
    private static readonly Guid TaskSchedulerGuid = new("de7b24ea-73c8-4a09-985d-5bdadcfa9017");
    private static readonly Guid SecurityAuditingGuid = new("54849625-5478-4994-a5ba-3e3b0328c30d");

    public EtwSessionManager(
        MonitorConfig config,
        ProcessTracker processTracker,
        EventPipeline pipeline,
        RuntimeDiagnostics diagnostics)
    {
        _config = config;
        _processTracker = processTracker;
        _pipeline = pipeline;
        _diagnostics = diagnostics;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        if (!WindowsNative.IsAdministrator())
        {
            _diagnostics.EtwSessionStatus = "Disabled (Not Administrator)";
            _diagnostics.AddWarning("ETW Kernel/Provider tracing requires Administrator privileges.");
            try { await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            return;
        }

        string sessionName = "TrackX_2_" + Guid.NewGuid().ToString("N")[..12];
        _diagnostics.BufferSizeMb = _config.EtwBufferSizeMb;

        await Task.Run(() =>
        {
            TraceEventSession? session = null;
            try
            {
                session = new TraceEventSession(sessionName)
                {
                    BufferSizeMB = _config.EtwBufferSizeMb
                };

                _diagnostics.EtwSessionStatus = "Active";
                EnableKernelKeywords(session);
                EnableUserProviders(session);
                AttachHandlers(session);

                using var cancelReg = cancellationToken.Register(() =>
                {
                    try { session.Stop(); } catch { }
                });

                using var lostTimer = new Timer(_ =>
                {
                    try
                    {
                        if (session?.Source != null)
                            _diagnostics.SetLostEvents(session.Source.EventsLost);
                    }
                    catch { }
                }, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));

                session.Source.Process();
                _diagnostics.SetLostEvents(session.Source.EventsLost);
                _diagnostics.EtwSessionStatus = "StoppedCleanly";
            }
            catch (Exception ex)
            {
                _diagnostics.EtwSessionStatus = $"Error: {ex.Message}";
                _diagnostics.AddProviderError($"ETW Session error: {ex.Message}");
            }
            finally
            {
                try { session?.Dispose(); } catch { }
            }
        }, CancellationToken.None).ConfigureAwait(false);
    }

    private void EnableKernelKeywords(TraceEventSession session)
    {
        var keywords = KernelTraceEventParser.Keywords.None;

        if (_config.EnableProcess) keywords |= KernelTraceEventParser.Keywords.Process;
        if (_config.EnableThreads) keywords |= KernelTraceEventParser.Keywords.Thread;
        if (_config.EnableModules) keywords |= KernelTraceEventParser.Keywords.ImageLoad;
        if (_config.EnableMemory) keywords |= KernelTraceEventParser.Keywords.VirtualAlloc;
        if (_config.EnableNetwork) keywords |= KernelTraceEventParser.Keywords.NetworkTCPIP;
        if (_config.EnableFileSystem) keywords |= KernelTraceEventParser.Keywords.FileIO | KernelTraceEventParser.Keywords.FileIOInit;
        if (_config.EnableRegistry) keywords |= KernelTraceEventParser.Keywords.Registry;
        if (_config.EnableAlpc) keywords |= KernelTraceEventParser.Keywords.AdvancedLocalProcedureCalls;

        if (keywords == KernelTraceEventParser.Keywords.None)
            keywords = KernelTraceEventParser.Keywords.Process;

        try
        {
            session.EnableKernelProvider(keywords);
            _diagnostics.AddActiveProvider($"NT Kernel Logger ({keywords})");
        }
        catch (Exception ex)
        {
            _diagnostics.AddProviderError($"Kernel Provider failed: {ex.Message}");
        }
    }

    private void EnableUserProviders(TraceEventSession session)
    {
        foreach (var desc in ProviderRegistry.Providers)
        {
            if (!desc.IsEnabled(_config))
                continue;

            try
            {
                var level = desc.Guid == PowerShellGuid ? TraceEventLevel.Informational : TraceEventLevel.Verbose;
                session.EnableProvider(desc.Guid, level, 0xFFFFFFFFFFFFFFFF);
                _diagnostics.AddActiveProvider(desc.Name);
            }
            catch (Exception ex)
            {
                _diagnostics.AddProviderError($"Provider '{desc.Name}' ({desc.Guid}) failed: {ex.Message}");
            }
        }
    }

    private void AttachHandlers(TraceEventSession session)
    {
        var kernel = session.Source.Kernel;

        if (_config.EnableProcess)
        {
            kernel.ProcessStart += d =>
            {
                var child = _processTracker.HandleProcessStart(
                    d.ProcessID,
                    d.ParentID,
                    d.ProcessName,
                    d.ImageFileName,
                    d.CommandLine,
                    d.SessionID,
                    d.TimeStamp.ToUniversalTime());

                if (child != null)
                {
                    _pipeline.TryEnqueue(new RawEventItem
                    {
                        TimestampUtc = child.StartTimeUtc,
                        Provider = "Kernel-Process",
                        EventName = "ProcessStart",
                        EventType = "Process:Start",
                        ProcessId = child.Pid,
                        ParentProcessId = child.ParentPid,
                        ThreadId = d.ThreadID,
                        Category = EventCategory.Process,
                        Details = new Dictionary<string, object?>
                        {
                            ["ProcessInstanceId"] = child.InstanceId,
                            ["ParentInstanceId"] = child.ParentInstanceId,
                            ["Name"] = child.Name,
                            ["ImagePath"] = child.ImagePath,
                            ["CommandLine"] = child.CommandLine,
                            ["SessionId"] = child.SessionId
                        }
                    });
                }
            };

            kernel.ProcessStop += d =>
            {
                var exited = _processTracker.HandleProcessStop(d.ProcessID, d.ExitStatus, d.TimeStamp.ToUniversalTime());
                if (exited != null)
                {
                    _pipeline.TryEnqueue(new RawEventItem
                    {
                        TimestampUtc = exited.ExitTimeUtc ?? d.TimeStamp.ToUniversalTime(),
                        Provider = "Kernel-Process",
                        EventName = "ProcessStop",
                        EventType = "Process:Exit",
                        ProcessId = exited.Pid,
                        ParentProcessId = exited.ParentPid,
                        ThreadId = d.ThreadID,
                        Category = EventCategory.Process,
                        Status = $"ExitCode={d.ExitStatus}",
                        Details = new Dictionary<string, object?>
                        {
                            ["ProcessInstanceId"] = exited.InstanceId,
                            ["ExitCode"] = d.ExitStatus,
                            ["LifetimeMs"] = exited.LifetimeMs
                        }
                    });
                }
            };
        }

        if (_config.EnableThreads)
        {
            kernel.ThreadStart += d =>
            {
                if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
                bool isRemote = d.ParentProcessID != 0 && d.ParentProcessID != d.ProcessID;
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = d.TimeStamp.ToUniversalTime(),
                    Provider = "Kernel-Thread",
                    EventName = "ThreadStart",
                    EventType = isRemote ? "Thread:RemoteStart" : "Thread:Start",
                    ProcessId = d.ProcessID,
                    ParentProcessId = d.ParentProcessID,
                    ThreadId = d.ThreadID,
                    Category = EventCategory.Thread,
                    Details = new Dictionary<string, object?>
                    {
                        ["StartAddr"] = $"0x{d.StartAddr:X}",
                        ["CreatorPid"] = d.ParentProcessID,
                        ["IsRemote"] = isRemote
                    }
                });
            };

            kernel.ThreadStop += d =>
            {
                if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = d.TimeStamp.ToUniversalTime(),
                    Provider = "Kernel-Thread",
                    EventName = "ThreadStop",
                    EventType = "Thread:Exit",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    Category = EventCategory.Thread,
                    Details = new Dictionary<string, object?>()
                });
            };
        }

        if (_config.EnableModules)
        {
            kernel.ImageLoad += d =>
            {
                if (!_processTracker.IsPidMonitored(d.ProcessID) || string.IsNullOrEmpty(d.FileName)) return;
                string eventType = d.FileName.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)
                    ? "Module:LoadDriver"
                    : "Module:Load";

                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = d.TimeStamp.ToUniversalTime(),
                    Provider = "Kernel-Image",
                    EventName = "ImageLoad",
                    EventType = eventType,
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    Category = EventCategory.Module,
                    Details = new Dictionary<string, object?>
                    {
                        ["FilePath"] = d.FileName,
                        ["ImageBase"] = $"0x{d.ImageBase:X}",
                        ["ImageSize"] = d.ImageSize,
                        ["DefaultBase"] = $"0x{d.DefaultBase:X}"
                    }
                });
            };

            kernel.ImageUnload += d =>
            {
                if (!_processTracker.IsPidMonitored(d.ProcessID) || string.IsNullOrEmpty(d.FileName)) return;
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = d.TimeStamp.ToUniversalTime(),
                    Provider = "Kernel-Image",
                    EventName = "ImageUnload",
                    EventType = "Module:Unload",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    Category = EventCategory.Module,
                    Details = new Dictionary<string, object?>
                    {
                        ["FilePath"] = d.FileName,
                        ["ImageBase"] = $"0x{d.ImageBase:X}",
                        ["ImageSize"] = d.ImageSize
                    }
                });
            };
        }

        if (_config.EnableMemory)
        {
            kernel.VirtualMemAlloc += d =>
            {
                if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = d.TimeStamp.ToUniversalTime(),
                    Provider = "Kernel-Memory",
                    EventName = "VirtualAlloc",
                    EventType = "Memory:VirtualAlloc",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    Category = EventCategory.Memory,
                    Details = new Dictionary<string, object?>
                    {
                        ["BaseAddr"] = $"0x{d.BaseAddr:X}",
                        ["Length"] = d.Length,
                        ["Flags"] = $"0x{d.Flags:X}"
                    }
                });
            };

            kernel.VirtualMemFree += d =>
            {
                if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = d.TimeStamp.ToUniversalTime(),
                    Provider = "Kernel-Memory",
                    EventName = "VirtualFree",
                    EventType = "Memory:VirtualFree",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    Category = EventCategory.Memory,
                    Details = new Dictionary<string, object?>
                    {
                        ["BaseAddr"] = $"0x{d.BaseAddr:X}",
                        ["Length"] = d.Length,
                        ["Flags"] = $"0x{d.Flags:X}"
                    }
                });
            };
        }

        if (_config.EnableMapView)
        {
            kernel.FileIOMapFile += d =>
            {
                if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = d.TimeStamp.ToUniversalTime(),
                    Provider = "Kernel-Memory",
                    EventName = "FileIOMapFile",
                    EventType = "Memory:MapView",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    Category = EventCategory.Memory,
                    Details = new Dictionary<string, object?>
                    {
                        ["ViewBase"] = $"0x{d.ViewBase:X}",
                        ["ViewSize"] = d.ViewSize,
                        ["FileKey"] = $"0x{d.FileKey:X}"
                    }
                });
            };
        }

        if (_config.EnableFileSystem)
        {
            AttachFileHandlers(kernel);
        }

        if (_config.EnableRegistry)
        {
            AttachRegistryHandlers(kernel);
        }

        if (_config.EnableNetwork)
        {
            AttachNetworkHandlers(kernel);
        }

        if (_config.EnableAlpc)
        {
            kernel.ALPCSendMessage += d =>
            {
                if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = d.TimeStamp.ToUniversalTime(),
                    Provider = "Kernel-ALPC",
                    EventName = "ALPCSendMessage",
                    EventType = "IPC:ALPC_Send",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    Category = EventCategory.Ipc,
                    Details = new Dictionary<string, object?>
                    {
                        ["MessageID"] = d.MessageID
                    }
                });
            };
        }

        session.Source.Dynamic.All += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            HandleDynamicEvent(d);
        };
    }

    private void AttachFileHandlers(KernelTraceEventParser kernel)
    {
        kernel.FileIOCreate += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOCreate",
                EventType = "File:Create",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "Create",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["IrpPtr"] = $"0x{d.IrpPtr:X}",
                    ["CreateOptions"] = $"0x{d.CreateOptions:X}",
                    ["FileAttributes"] = $"0x{d.FileAttributes:X}"
                }
            });
        };

        kernel.FileIORead += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIORead",
                EventType = "File:Read",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "Read",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}",
                    ["IoSize"] = (long)d.IoSize
                }
            });
        };

        kernel.FileIOWrite += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOWrite",
                EventType = "File:Write",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "Write",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}",
                    ["IoSize"] = (long)d.IoSize
                }
            });
        };

        kernel.FileIORename += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIORename",
                EventType = "File:Rename",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "Rename",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}"
                }
            });
        };

        kernel.FileIODelete += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIODelete",
                EventType = "File:Delete",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "Delete",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}"
                }
            });
        };

        kernel.FileIOClose += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOClose",
                EventType = "File:Close",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "Close",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}"
                }
            });
        };

        kernel.FileIOFlush += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOFlush",
                EventType = "File:Flush",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "Flush",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}"
                }
            });
        };

        kernel.FileIODirEnum += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIODirEnum",
                EventType = "File:DirEnum",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "DirEnum",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}"
                }
            });
        };

        kernel.FileIOSetInfo += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOSetInfo",
                EventType = "File:SetInfo",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "SetInfo",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}",
                    ["IrpPtr"] = $"0x{d.IrpPtr:X}",
                    ["InfoClass"] = d.InfoClass.ToString()
                }
            });
        };

        kernel.FileIOQueryInfo += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOQueryInfo",
                EventType = "File:QueryInfo",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "QueryInfo",
                    ["FilePath"] = d.FileName,
                    ["FileObject"] = $"0x{d.FileObject:X}",
                    ["FileKey"] = $"0x{d.FileKey:X}",
                    ["IrpPtr"] = $"0x{d.IrpPtr:X}",
                    ["InfoClass"] = d.InfoClass.ToString()
                }
            });
        };

        kernel.FileIOFileCreate += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOFileCreate",
                EventType = "File:FileKeyName",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "FileKeyName",
                    ["FilePath"] = d.FileName,
                    ["FileKey"] = $"0x{d.FileKey:X}"
                }
            });
        };

        kernel.FileIOName += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOName",
                EventType = "File:FileKeyName",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "FileKeyName",
                    ["FilePath"] = d.FileName,
                    ["FileKey"] = $"0x{d.FileKey:X}"
                }
            });
        };

        kernel.FileIOOperationEnd += d =>
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-File",
                EventName = "FileIOOperationEnd",
                EventType = "File:OperationEnd",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.FileSystem,
                NtStatus = (uint)d.NtStatus,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = "OperationEnd",
                    ["IrpPtr"] = $"0x{d.IrpPtr:X}",
                    ["ExtraInfo"] = $"0x{d.ExtraInfo:X}"
                }
            });
        };
    }

    private void AttachRegistryHandlers(KernelTraceEventParser kernel)
    {
        void EnqueueReg(RegistryTraceData d, string op, string eventType)
        {
            if (!_processTracker.IsPidMonitored(d.ProcessID)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = d.TimeStamp.ToUniversalTime(),
                Provider = "Kernel-Registry",
                EventName = d.EventName,
                EventType = eventType,
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                Category = EventCategory.Registry,
                NtStatus = (uint)d.Status,
                Details = new Dictionary<string, object?>
                {
                    ["Operation"] = op,
                    ["KeyPath"] = d.KeyName,
                    ["KeyHandle"] = $"0x{d.KeyHandle:X}",
                    ["ValueName"] = string.IsNullOrEmpty(d.ValueName) ? null : d.ValueName
                }
            });
        }

        kernel.RegistryCreate += d => EnqueueReg(d, "CreateKey", "Registry:CreateKey");
        kernel.RegistryOpen += d => EnqueueReg(d, "OpenKey", "Registry:OpenKey");
        kernel.RegistryClose += d => EnqueueReg(d, "CloseKey", "Registry:CloseKey");
        kernel.RegistryDelete += d => EnqueueReg(d, "DeleteKey", "Registry:DeleteKey");
        kernel.RegistrySetValue += d => EnqueueReg(d, "SetValue", "Registry:SetValue");
        kernel.RegistryDeleteValue += d => EnqueueReg(d, "DeleteValue", "Registry:DeleteValue");
        kernel.RegistryQueryValue += d => EnqueueReg(d, "QueryValue", "Registry:QueryValue");
        kernel.RegistryQuery += d => EnqueueReg(d, "QueryKey", "Registry:QueryKey");
        kernel.RegistryEnumerateKey += d => EnqueueReg(d, "EnumerateKey", "Registry:EnumerateKey");
        kernel.RegistryEnumerateValueKey += d => EnqueueReg(d, "EnumerateValue", "Registry:EnumerateValue");
        kernel.RegistrySetInformation += d => EnqueueReg(d, "SetInformation", "Registry:SetInformation");
        kernel.RegistryKCBCreate += d => EnqueueReg(d, "OpenKey", "Registry:KCBCreate");
        kernel.RegistryKCBDelete += d => EnqueueReg(d, "CloseKey", "Registry:KCBDelete");
    }

    private void AttachNetworkHandlers(KernelTraceEventParser kernel)
    {
        void EnqueueTcp(int pid, int tid, DateTime ts, string eventName, string op, IPAddress saddr, int sport, IPAddress daddr, int dport, int size)
        {
            if (!_processTracker.IsPidMonitored(pid)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = ts,
                Provider = "Kernel-Network",
                EventName = eventName,
                EventType = $"Net:TCP_{op}",
                ProcessId = pid,
                ThreadId = tid,
                Category = EventCategory.Network,
                Details = new Dictionary<string, object?>
                {
                    ["Protocol"] = "TCP",
                    ["Operation"] = op,
                    ["LocalIp"] = saddr.ToString(),
                    ["LocalPort"] = sport,
                    ["RemoteIp"] = daddr.ToString(),
                    ["RemotePort"] = dport,
                    ["Bytes"] = (long)size
                }
            });
        }

        kernel.TcpIpConnect += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpConnect", "Connect", d.saddr, d.sport, d.daddr, d.dport, 0);
        kernel.TcpIpConnectIPV6 += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpConnectIPV6", "Connect", d.saddr, d.sport, d.daddr, d.dport, 0);
        kernel.TcpIpDisconnect += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpDisconnect", "Disconnect", d.saddr, d.sport, d.daddr, d.dport, 0);
        kernel.TcpIpDisconnectIPV6 += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpDisconnectIPV6", "Disconnect", d.saddr, d.sport, d.daddr, d.dport, 0);
        kernel.TcpIpSend += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpSend", "Send", d.saddr, d.sport, d.daddr, d.dport, d.size);
        kernel.TcpIpSendIPV6 += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpSendIPV6", "Send", d.saddr, d.sport, d.daddr, d.dport, d.size);
        kernel.TcpIpRecv += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpRecv", "Receive", d.saddr, d.sport, d.daddr, d.dport, d.size);
        kernel.TcpIpRecvIPV6 += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpRecvIPV6", "Receive", d.saddr, d.sport, d.daddr, d.dport, d.size);
        kernel.TcpIpRetransmit += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpRetransmit", "Retransmit", d.saddr, d.sport, d.daddr, d.dport, 0);
        kernel.TcpIpRetransmitIPV6 += d => EnqueueTcp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "TcpIpRetransmitIPV6", "Retransmit", d.saddr, d.sport, d.daddr, d.dport, 0);

        void EnqueueUdp(int pid, int tid, DateTime ts, string eventName, string op, IPAddress saddr, int sport, IPAddress daddr, int dport, int size)
        {
            if (!_processTracker.IsPidMonitored(pid)) return;
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = ts,
                Provider = "Kernel-Network",
                EventName = eventName,
                EventType = $"Net:UDP_{op}",
                ProcessId = pid,
                ThreadId = tid,
                Category = EventCategory.Network,
                Details = new Dictionary<string, object?>
                {
                    ["Protocol"] = "UDP",
                    ["Operation"] = op,
                    ["LocalIp"] = saddr.ToString(),
                    ["LocalPort"] = sport,
                    ["RemoteIp"] = daddr.ToString(),
                    ["RemotePort"] = dport,
                    ["Bytes"] = (long)size
                }
            });
        }

        kernel.UdpIpSend += d => EnqueueUdp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "UdpIpSend", "Send", d.saddr, d.sport, d.daddr, d.dport, d.size);
        kernel.UdpIpSendIPV6 += d => EnqueueUdp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "UdpIpSendIPV6", "Send", d.saddr, d.sport, d.daddr, d.dport, d.size);
        kernel.UdpIpRecv += d => EnqueueUdp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "UdpIpRecv", "Receive", d.saddr, d.sport, d.daddr, d.dport, d.size);
        kernel.UdpIpRecvIPV6 += d => EnqueueUdp(d.ProcessID, d.ThreadID, d.TimeStamp.ToUniversalTime(), "UdpIpRecvIPV6", "Receive", d.saddr, d.sport, d.daddr, d.dport, d.size);
    }

    private void HandleDynamicEvent(TraceEvent d)
    {
        var guid = d.ProviderGuid;
        var ts = d.TimeStamp.ToUniversalTime();

        if (guid == DnsGuid)
        {
            if ((int)d.ID == 3006 || (int)d.ID == 3008 || (int)d.ID == 3010 || (int)d.ID == 3020)
            {
                string queryName = d.PayloadByName("QueryName")?.ToString()?.Trim() ?? "";
                if (string.IsNullOrEmpty(queryName)) return;

                string? queryType = d.PayloadByName("QueryType")?.ToString();
                string? queryResults = d.PayloadByName("QueryResults")?.ToString();
                string? status = d.PayloadByName("Status")?.ToString();
                var ips = string.IsNullOrEmpty(queryResults) ? new List<string>() : ParseDnsResults(queryResults);

                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = ts,
                    Provider = "DNS-Client",
                    EventName = d.EventName,
                    EventType = (int)d.ID == 3006 ? "DNS:Query" : "DNS:Response",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    ActivityId = d.ActivityID,
                    RelatedActivityId = d.RelatedActivityID,
                    Category = EventCategory.Dns,
                    Status = status,
                    Details = new Dictionary<string, object?>
                    {
                        ["QueryName"] = queryName,
                        ["QueryType"] = queryType,
                        ["ResolvedIps"] = ips
                    }
                });
            }
        }
        else if (guid == SchannelGuid && (int)d.ID == 36870)
        {
            string server = d.PayloadByName("ServerName")?.ToString() ?? "";
            if (!string.IsNullOrEmpty(server))
            {
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = ts,
                    Provider = "Schannel",
                    EventName = "TLSHandshake",
                    EventType = "HTTPS:TLS_Handshake",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    ActivityId = d.ActivityID,
                    Category = EventCategory.Network,
                    Details = new Dictionary<string, object?> { ["ServerName"] = server }
                });
            }
        }
        else if (guid == WinHttpGuid && (int)d.ID == 2007)
        {
            string url = d.PayloadByName("Url")?.ToString() ?? "";
            if (!string.IsNullOrEmpty(url))
            {
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = ts,
                    Provider = "WinHTTP",
                    EventName = "WinHTTPSend",
                    EventType = "HTTP:WinHTTP",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    ActivityId = d.ActivityID,
                    Category = EventCategory.Network,
                    Details = new Dictionary<string, object?> { ["Url"] = url }
                });
            }
        }
        else if (guid == WinInetGuid)
        {
            for (int i = 0; i < d.PayloadNames.Length; i++)
            {
                string val = d.PayloadString(i);
                if (!string.IsNullOrEmpty(val) &&
                    (val.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                     val.StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
                {
                    _pipeline.TryEnqueue(new RawEventItem
                    {
                        TimestampUtc = ts,
                        Provider = "WinINet",
                        EventName = d.EventName,
                        EventType = "HTTP:WinINet",
                        ProcessId = d.ProcessID,
                        ThreadId = d.ThreadID,
                        ActivityId = d.ActivityID,
                        Category = EventCategory.Network,
                        Details = new Dictionary<string, object?> { ["Url"] = val }
                    });
                    break;
                }
            }
        }
        else if (guid == HttpSysGuid && d.EventName.Contains("Parse", StringComparison.OrdinalIgnoreCase))
        {
            string uri = d.PayloadByName("Url")?.ToString() ?? "";
            if (!string.IsNullOrEmpty(uri))
            {
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = ts,
                    Provider = "HttpService",
                    EventName = d.EventName,
                    EventType = "HTTP:HttpSys",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    ActivityId = d.ActivityID,
                    Category = EventCategory.Network,
                    Details = new Dictionary<string, object?> { ["Url"] = uri }
                });
            }
        }
        else if (guid == DotNetHttpGuid && (int)d.ID == 1)
        {
            string scheme = d.PayloadByName("scheme")?.ToString() ?? "";
            string host = d.PayloadByName("host")?.ToString() ?? "";
            string path = d.PayloadByName("pathAndQuery")?.ToString() ?? "";
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = ts,
                Provider = "System.Net.Http",
                EventName = "RequestStart",
                EventType = "HTTP:DotNet",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                ActivityId = d.ActivityID,
                Category = EventCategory.Network,
                Details = new Dictionary<string, object?> { ["Url"] = $"{scheme}://{host}{path}" }
            });
        }
        else if (guid == WmiGuid && d.EventName.Contains("Start", StringComparison.OrdinalIgnoreCase))
        {
            string wmiData = d.PayloadByName("Query")?.ToString() ??
                             d.PayloadByName("Operation")?.ToString() ?? "";
            if (!string.IsNullOrEmpty(wmiData) && !wmiData.Contains("WmiPerfInst", StringComparison.OrdinalIgnoreCase))
            {
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = ts,
                    Provider = "WMI-Activity",
                    EventName = d.EventName,
                    EventType = "IPC:WMI",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    ActivityId = d.ActivityID,
                    Category = EventCategory.Ipc,
                    Details = new Dictionary<string, object?> { ["Query"] = wmiData }
                });
            }
        }
        else if (guid == RpcGuid && d.Opcode == TraceEventOpcode.Start)
        {
            string uuid = d.PayloadByName("InterfaceUuid")?.ToString() ?? "";
            if (!string.IsNullOrEmpty(uuid))
            {
                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = ts,
                    Provider = "RPC",
                    EventName = d.EventName,
                    EventType = "IPC:RPC_Call",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    ActivityId = d.ActivityID,
                    Category = EventCategory.Ipc,
                    Details = new Dictionary<string, object?> { ["InterfaceUuid"] = uuid }
                });
            }
        }
        else if (guid == AmsiGuid && (int)d.ID == 1101)
        {
            string? appName = d.PayloadByName("appname")?.ToString();
            string? contentName = d.PayloadByName("contentname")?.ToString();
            string? scanResult = d.PayloadByName("scanResult")?.ToString();
            string? contentSize = d.PayloadByName("contentsize")?.ToString();
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = ts,
                Provider = "AMSI",
                EventName = "AmsiScan",
                EventType = "Security:AMSI_Scan",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                ActivityId = d.ActivityID,
                Category = EventCategory.Security,
                Status = scanResult,
                Details = new Dictionary<string, object?>
                {
                    ["AppName"] = appName,
                    ["ContentName"] = contentName,
                    ["ContentSize"] = contentSize,
                    ["ScanResult"] = scanResult
                }
            });
        }
        else if (guid == PowerShellGuid)
        {
            int id = (int)d.ID;
            if (id is 4103 or 4104 or 7937)
            {
                string? cmd = d.PayloadByName("CommandName")?.ToString() ??
                              d.PayloadByName("ScriptBlockText")?.ToString() ??
                              d.PayloadByName("Payload")?.ToString();
                if (!string.IsNullOrEmpty(cmd) && cmd.Length > 512)
                    cmd = cmd[..512] + "...";

                _pipeline.TryEnqueue(new RawEventItem
                {
                    TimestampUtc = ts,
                    Provider = "PowerShell",
                    EventName = d.EventName,
                    EventType = $"PowerShell:Event_{id}",
                    ProcessId = d.ProcessID,
                    ThreadId = d.ThreadID,
                    ActivityId = d.ActivityID,
                    Category = EventCategory.PowerShell,
                    Details = new Dictionary<string, object?>
                    {
                        ["EventId"] = id,
                        ["Path"] = d.PayloadByName("Path")?.ToString(),
                        ["Preview"] = cmd
                    }
                });
            }
        }
        else if (guid == ServicesGuid || guid == TaskSchedulerGuid)
        {
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = ts,
                Provider = guid == ServicesGuid ? "ServiceControlManager" : "TaskScheduler",
                EventName = d.EventName,
                EventType = guid == ServicesGuid ? "Service:SCM" : "Service:TaskScheduler",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                ActivityId = d.ActivityID,
                Category = EventCategory.Service,
                Details = new Dictionary<string, object?>
                {
                    ["TaskName"] = d.PayloadByName("TaskName")?.ToString(),
                    ["ServiceName"] = d.PayloadByName("ServiceName")?.ToString()
                }
            });
        }
        else if (guid == DotNetSocketsGuid)
        {
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = ts,
                Provider = "System.Net.Sockets",
                EventName = d.EventName,
                EventType = $"Net:DotNetSocket_{d.EventName}",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                ActivityId = d.ActivityID,
                Category = EventCategory.Network,
                Details = new Dictionary<string, object?>
                {
                    ["Address"] = d.PayloadByName("address")?.ToString()
                }
            });
        }
        else if (guid == SecurityAuditingGuid)
        {
            _pipeline.TryEnqueue(new RawEventItem
            {
                TimestampUtc = ts,
                Provider = "Security-Auditing",
                EventName = d.EventName,
                EventType = $"Security:Audit_{(int)d.ID}",
                ProcessId = d.ProcessID,
                ThreadId = d.ThreadID,
                ActivityId = d.ActivityID,
                Category = EventCategory.Security,
                Details = new Dictionary<string, object?>
                {
                    ["AuditEventId"] = (int)d.ID
                }
            });
        }
    }

    private static List<string> ParseDnsResults(string results)
    {
        var ips = new List<string>();
        var parts = results.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            string cleaned = Regex.Replace(part.Trim(), @"^type:\d+\s*", "");
            if (IPAddress.TryParse(cleaned, out var ip))
                ips.Add(ip.ToString());
        }
        return ips;
    }
}
