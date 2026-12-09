# TrackX v2.0 — Windows Process Runtime Behavior Analysis Tool

[English](README.md) | [繁體中文](README.zh-TW.md)

## Overview

TrackX is a command-line dynamic runtime behavior analysis tool built on **Event Tracing for Windows (ETW)** and **Windows Internals**. It monitors a target executable (or attaches to a running process) along with its entire descendant process tree.

v2.0 introduces a complete architectural modernization featuring a bounded non-blocking event pipeline, PID-reuse-safe process tracking, cross-provider behavioral correlation, safe artifact collection, dual privilege modes, and structured **JSON Report 2.0** output.

---

## Key Features

- **Dual Privilege Modes & Automatic UAC Elevation (`--mode`)**:
  - **Administrator (Full ETW)**: Enables the NT Kernel Logger and user-mode ETW providers for comprehensive visibility into process, thread, module, file, registry, network, DNS, memory, and IPC activity.
  - **StandardUser (User-Space Fallback)**: Automatically activates when running without Administrator privileges. Uses `CreateToolhelp32Snapshot` polling for child process discovery/exit, `IpHlpApi` (`GetExtendedTcpTable`) polling for IPv4/IPv6 TCP connections, token/PEB metadata enrichment, and `StdOut`/`StdErr` capture.
  - Supports automatic UAC self-elevation attempts based on `--mode` (can be disabled via `--no-elevate`).
- **Advanced Process Tracking & Tree Reconstruction**:
  - Uses unique `ProcessInstanceId` (`p<PID>_<seq>`) identifiers to prevent **PID reuse** collisions.
  - Tracks multi-generation child process trees (`ProcessTree`), handles fast-exiting parent processes, and waits for the entire process tree to exit before finalizing.
  - Enriches processes with image path, SHA256, architecture (`x86` / `x64` / `ARM64`), User/SID, Session ID, Integrity Level, Elevation status, and (for accessible 64-bit processes) PEB `WorkingDirectory` and safe environment metadata.
- **Advanced File System Monitoring & Correlation**:
  - Tracks `Create`, `Read`, `Write`, `Rename`, `Delete`, `Close`, `Flush`, `DirEnum`, `SetInfo`, `QueryInfo`, and `OperationEnd`.
  - Correlates `FileObject`, `FileKey`, and `IrpPtr` across operations, computes I/O duration (`OperationDurationMs`), records `NtStatus`, normalizes `\Device\HarddiskVolumeX\` paths, and identifies Named Pipes (`\Device\NamedPipe\...`).
- **Advanced Registry Monitoring**:
  - Tracks `CreateKey`, `OpenKey`, `CloseKey`, `DeleteKey`, `SetValue`, `DeleteValue`, `QueryValue`, `QueryKey`, `EnumerateKey`, `EnumerateValue`, and `SetInformation`.
  - Resolves missing paths via `KeyHandle` / `KCB` tracking, normalizes `\REGISTRY\MACHINE` (`HKLM`) and `\REGISTRY\USER\<SID>` (`HKCU`/`HKU`), and detects `WOW6432Node` (`32-bit (WOW64)` / `64-bit`).
- **Network & DNS Tracking**:
  - Supports IPv4 and IPv6 for TCP (`Connect`, `Disconnect`, `Send`, `Receive`, `Retransmit`) and UDP (`Send`, `Receive`).
  - Monitors DNS queries and responses and assigns explicit confidence levels (`High` / `Estimated` / `Unknown`) to domain-IP correlations instead of guessing from global timing alone.
- **Extended Windows Runtime Activity**:
  - Thread creation/exit (including cross-process `Thread:RemoteStart`), DLL/driver load and unload (`Module:Load` / `LoadDriver` / `Unload`), memory allocation (`VirtualAlloc` / `VirtualFree` / `MapView`), ALPC / WMI / RPC, AMSI scan metadata, PowerShell (`4103` / `4104` / `7937`), SCM services, and Task Scheduler events.
- **Cross-Provider Correlation Engine (`CorrelationEngine`)**:
  - Automatically links `ParentChildSpawn`, `FileLifecycle`, `NetworkSession`, `RemoteThreadCreation`, and `DropAndExecute` behavioral chains with confidence labels (`Confirmed` / `High` / `Estimated` / `Unknown`).
- **Safe Artifact Collection (`-a`)**:
  - Preserves directory structure (`files/<Drive>/...`), computes SHA256, blocks Path Traversal and ZIP Slip, protects critical system directories, handles locked/deleted/oversized files, and writes `manifest.json` inside the ZIP archive.
- **High-Throughput Bounded Pipeline & Atomic Reporting**:
  - Uses a bounded `Channel<RawEventItem>` with backpressure to avoid blocking ETW callbacks, tracks `LostEvents` and `DroppedEvents`, and writes reports atomically via `.tmp` replacement.

---

## Requirements

- **OS**: Windows 10 / 11 (x64)
- **Runtime**: [.NET 8.0 SDK / Runtime](https://dotnet.microsoft.com/download/dotnet/8.0) *(not required when using the self-contained release binary)*

---

## Build & Test

```powershell
# Build Release configuration
dotnet build -c Release

# Run unit and integration tests
dotnet test -c Release
```

---

## Usage

### Basic Syntax

```powershell
# Launch and monitor a target executable
TrackX.exe <target.exe> [options] [-- <target-args>]

# Attach to a running process
TrackX.exe --pid <pid> [options]

# Run environment and ETW readiness diagnostics
TrackX.exe --diagnostics

# List all supported ETW providers
TrackX.exe --list-providers
```

### Privilege Modes (`--mode`)

| Mode | Behavior When Not Elevated | On Elevation Cancel or Failure |
| --- | --- | --- |
| `--mode auto` (default) | Attempts UAC self-elevation in interactive terminals (unless `--no-elevate` is specified) | Falls back to `StandardUser (User-Space Fallback)` mode |
| `--mode admin` | Attempts UAC self-elevation and requires Administrator (Full ETW) | Exits with error code `4` |
| `--mode user` | Skips elevation and runs directly in `StandardUser` mode | — |

### CLI Options

| Option | Description |
| --- | --- |
| `<target.exe>` | Target executable path to launch and monitor. |
| `--pid <pid>` | Attach to an already running process by PID. |
| `--duration <seconds>` | Automatically stop tracing and write the report after N seconds. |
| `--mode <auto\|admin\|user>` | Privilege mode selection (default: `auto`). |
| `--no-elevate` | Do not prompt for UAC elevation in `auto` mode. |
| `--args <string>` | Command-line arguments passed to the target executable (or use `-- <args>`). |
| `-o, --output <path>` | Output JSON report path (default: `proc_report.json`). |
| `-a, --artifacts <path>` | Enable artifact backup and specify the output ZIP path. |
| `--format <json>` | Output format (currently `json`). |
| `-v, --verbose` | Verbose mode; prints live events to the console (throttled). |
| `-q, --quiet` | Quiet mode; suppresses banner and summary output. |
| `--buffer-mb <mb>` | ETW session buffer size in MB (`4..1024`, default: `64`). |
| `--filter-level <level>` | Noise filtering preset: `none`, `standard` (default), or `strict`. |
| `--high-signal` | Shortcut for `--filter-level strict` (filters `Read`, `Query*`, `Close`, `OpenKey`, `Module:Unload`, `TCP_Send/Receive`, etc.). |
| `--no-filter` | Shortcut for `--filter-level none` (disable built-in noise filtering and coalescing). |
| `--no-coalesce` | Disable collapsing repeated identical events (`RepeatCount`) in `Events[]`. |
| `--no-events` | Omit the raw `Events[]` array from the report (keep aggregated `FileActivities`, `RegistryActivities`, `NetworkActivities`, `Correlations`, etc.). |
| `--only <cats>` | Only enable specified categories (comma-separated: `process,filesystem,registry,network,threads,modules,memory,alpc,mapview,security,powershell,services`). |
| `--no-process` / `--no-filesystem` / `--no-registry` / `--no-network` / `--no-threads` / `--no-modules` | Individually disable default-enabled categories. |
| `--exclude-path <pats>` | Exclude file or registry paths matching wildcard patterns (`*` supported, comma-separated or repeatable). |
| `--include-path <pats>` | Only keep file or registry paths matching wildcard patterns (`*` supported). |
| `--exclude-event <pats>` | Exclude `EventType` values matching patterns (e.g., `File:Read,Module:*`). |
| `--exclude-process <names>` | Exclude events from matching process names (e.g., `conhost.exe`). |
| `--process` | Enable process creation/exit tracking (enabled by default). |
| `--filesystem` | Enable file system I/O tracking (enabled by default). |
| `--registry` | Enable registry activity tracking (enabled by default). |
| `--network` | Enable TCP/UDP/DNS/HTTP/TLS tracking (enabled by default). |
| `--threads` | Enable thread creation/exit tracking (enabled by default). |
| `--modules` | Enable DLL/driver load/unload tracking (enabled by default). |
| `--memory` | Enable `VirtualAlloc` / `VirtualFree` tracking. |
| `--alpc` | Enable ALPC, WMI, and RPC IPC tracking. |
| `--mapview` | Enable `FileIOMapFile` memory-mapped file tracking. |
| `--security` | Enable AMSI and Security Auditing providers. |
| `--powershell` | Enable PowerShell Operational / Script Block events. |
| `--services` | Enable Service Control Manager and Task Scheduler events. |
| `--all` | Enable all monitoring categories above. |
| `--paranoid` | Enable all monitoring categories with maximum verbosity. |
| `--admin` | Launch the target process with `runas`. |
| `--diagnostics` | Run system environment and ETW privilege diagnostics. |
| `--list-providers` | List all supported ETW providers and GUIDs. |
| `--version` | Display version information. |
| `-h, --help` | Display help message. |

### Examples

```powershell
# 1. Monitor a sample for 30s in default auto mode with full categories and artifacts
.\TrackX.exe C:\samples\sample.exe --duration 30 -o report.json -a artifacts.zip --all -v

# 2. Require Administrator Full ETW mode and pass arguments to the target
.\TrackX.exe C:\Windows\System32\cmd.exe --mode admin -o cmd_report.json -- /c whoami

# 3. Attach to an existing process in StandardUser mode
.\TrackX.exe --pid 1234 --mode user --duration 15 -o attach_report.json

# 4. Run system diagnostics
.\TrackX.exe --diagnostics
```

---

## JSON Report 2.0 Schema

Reports use **UTC ISO 8601** timestamps, atomic file replacement, and include `ReportWriter.DetectSchemaVersion` / `ReportWriter.MigrateV1ToV2` for legacy v1.0 report detection and migration.

```json
{
  "SchemaVersion": "2.0",
  "Tool": {
    "Name": "TrackX",
    "Version": "2.2.0",
    "Runtime": ".NET 8.0.x",
    "OsVersion": "Microsoft Windows NT ..."
  },
  "Session": {
    "Id": "ba2c7490-3092-4761-b458-be66c3feae2c",
    "StartTimeUtc": "2026-12-09T15:03:38.8783065Z",
    "EndTimeUtc": "2026-12-09T15:03:39.5123524Z",
    "DurationMs": 634.0459,
    "IsElevated": true,
    "PrivilegeMode": "Administrator (Full ETW)",
    "Mode": "Launch",
    "EnabledCategories": ["Process", "FileSystem", "Registry", "Network", "Threads", "Modules"],
    "ModeCapabilities": ["..."]
  },
  "Target": {
    "Path": "C:\\samples\\sample.exe",
    "Sha256": "...",
    "SizeBytes": 123456,
    "Owner": "...",
    "Permissions": "..."
  },
  "Statistics": {
    "TotalProcesses": 2,
    "TotalEvents": 120,
    "FilteredEvents": 450,
    "CoalescedEvents": 1200,
    "TruncatedEvents": 0,
    "LostEvents": 0,
    "DroppedEvents": 0,
    "TotalFiles": 12,
    "TotalRegistryActivities": 8,
    "TotalConnections": 3,
    "TotalDnsQueries": 2,
    "TotalCorrelations": 5,
    "TotalArtifactsCollected": 4,
    "TotalArtifactsFailed": 0
  },
  "Processes": [],
  "ProcessTree": [],
  "Events": [],
  "FileActivities": [],
  "RegistryActivities": [],
  "NetworkActivities": [],
  "DnsActivities": [],
  "Correlations": [],
  "Artifacts": [],
  "Diagnostics": {}
}
```

---

## Artifacts ZIP Structure

When `-a <file.zip>` is enabled, the archive contains:
- `files/<Drive>/<OriginalRelativePath>`: Preserves original directory layout while filtering protected system directories and path traversal sequences.
- `manifest.json`: Records each file's `ZipEntry`, `OriginalPath`, `SizeBytes`, `Sha256`, `SourcePid`, `SourceProcessInstanceId`, `EventType`, `FirstSeenUtc`, `LastSeenUtc`, `CaptureTimeUtc`, and `Status` (`Collected`, `DeletedBeforeCapture`, `LockedTimeout`, `SkippedTooLarge`, `SkippedPathTraversal`, etc.).

---

## Project Architecture

- `TrackX.Core`: Domain models, Windows Native P/Invoke, ETW session management, bounded event pipeline, subsystem trackers, correlation engine, artifact manager, diagnostics, and report writer.
- `TrackX`: CLI host, argument parser, UAC mode switching, and live console output.
- `TrackX.Tests`: xUnit unit and integration test suite.

---

## Known Limitations & Privileges

1. **Kernel ETW Privileges**: The Windows NT Kernel Logger and most ETW providers require Administrator privileges. Without elevation, TrackX runs in `StandardUser` fallback mode (process polling, TCP table polling, metadata enrichment, and console output).
2. **Security Auditing Provider**: `Microsoft-Windows-Security-Auditing` typically requires `SYSTEM` or `SeSecurityPrivilege` and may be denied even under standard Administrator elevation; TrackX records such errors in `Diagnostics.ProviderErrors` and continues tracing with all other providers.
3. **Cross-Process PEB Reading**: `WorkingDirectory` and safe environment metadata are read best-effort from 64-bit processes where `PROCESS_VM_READ` is permitted; protected or mismatched-architecture processes are skipped without guessing.
4. **Transient & Locked Files**: Files deleted immediately after creation or exclusively locked beyond the retry window cannot be copied and are recorded honestly as `DeletedBeforeCapture` or `LockedTimeout`.

---

## Security Warning

This tool executes and monitors target binaries, which may include malware. Always run untrusted samples inside an isolated environment (such as a virtual machine or sandbox).

## License

This project is licensed under the MIT License.
