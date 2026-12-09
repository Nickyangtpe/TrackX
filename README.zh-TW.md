# TrackX v2.0 — Windows Process Runtime Behavior Analysis Tool

[English](README.md) | [繁體中文](README.zh-TW.md)

## 概述

TrackX 是一個基於 **Windows 事件追蹤 (ETW)** 與 **Windows Internals** 的命令列動態行為分析工具，用於深入監控指定執行檔（或附加至執行中程序）及其所有衍生子程序的系統行為。

v2.0 完成了全面架構現代化，提供高吞吐量、低記憶體開銷的事件管線、精準的跨程序關聯、安全的成品收集，以及結構化的 **JSON Report 2.0** 輸出。

---

## 核心功能

- **雙權限模式與自動提權 (`--mode`)**：
  - **Administrator (Full ETW)**：啟用 NT Kernel Logger 與多項使用者模式 ETW Providers，完整追蹤程序、執行緒、模組、檔案、註冊表、網路、DNS、記憶體與 IPC 行為。
  - **StandardUser (User-Space Fallback)**：無系統管理員權限時自動切換，透過 `CreateToolhelp32Snapshot` 輪詢子程序建立/結束、`IpHlpApi` (`GetExtendedTcpTable`) 輪詢 IPv4/IPv6 TCP 連線、Token/PEB Metadata 補充與 `StdOut`/`StdErr` 擷取，維持基本可用性。
  - 支援依模式自動透過 UAC 嘗試取得系統管理員權限（可搭配 `--no-elevate` 停用）。
- **進階程序追蹤與程序樹重建**：
  - 以 `ProcessInstanceId` (`p<PID>_<seq>`) 區分程序實例，徹底解決 **PID Reuse** 關聯錯亂問題。
  - 支援多層級子程序樹 (`ProcessTree`)、快速結束父程序關聯，以及自動等待整個程序樹結束。
  - 補充程序映像路徑、SHA256、架構 (`x86` / `x64` / `ARM64`)、User / SID、Session ID、Integrity Level、Elevation 狀態，以及（可安全讀取 64 位元 PEB 時）`WorkingDirectory` 與安全的環境變數 Metadata。
- **進階檔案系統監控與關聯**：
  - 監控 `Create`、`Read`、`Write`、`Rename`、`Delete`、`Close`、`Flush`、`DirEnum`、`SetInfo`、`QueryInfo` 與 `OperationEnd`。
  - 透過 `FileObject`、`FileKey` 與 `IrpPtr` 串聯同一個檔案的生命週期，計算 I/O 操作耗時 (`OperationDurationMs`) 並記錄 `NtStatus`，同時轉換 `\Device\HarddiskVolumeX\` 為磁碟機路徑並偵測 Named Pipe (`\Device\NamedPipe\...`)。
- **進階註冊表監控**：
  - 監控 `CreateKey`、`OpenKey`、`CloseKey`、`DeleteKey`、`SetValue`、`DeleteValue`、`QueryValue`、`QueryKey`、`EnumerateKey`、`EnumerateValue` 與 `SetInformation`。
  - 透過 `KeyHandle` / `KCB` 解析缺失路徑，並正規化 `\REGISTRY\MACHINE` (`HKLM`)、`\REGISTRY\USER\<SID>` (`HKCU`/`HKU`) 與 `WOW6432Node` (`32-bit (WOW64)` / `64-bit`)。
- **完整網路與 DNS 追蹤**：
  - 支援 IPv4 / IPv6 的 TCP (`Connect`、`Disconnect`、`Send`、`Receive`、`Retransmit`) 與 UDP (`Send`、`Receive`)。
  - 監控 DNS 查詢與回應，並依程序本地或系統全域快取明確標示域名關聯可信度 (`High` / `Estimated` / `Unknown`)，避免將時間接近的查詢誤判為確定來源。
- **擴展 Windows 執行期行為追蹤**：
  - 執行緒建立/結束（含遠端執行緒注入偵測 `Thread:RemoteStart`）、DLL/驅動程式載入與卸載 (`Module:Load` / `LoadDriver` / `Unload`)、記憶體配置 (`VirtualAlloc` / `VirtualFree` / `MapView`)、ALPC / WMI / RPC、AMSI 掃描中繼資料、PowerShell (`4103` / `4104` / `7937`)、SCM 服務與 Task Scheduler。
- **跨 Provider 事件關聯引擎 (`CorrelationEngine`)**：
  - 自動建立 `ParentChildSpawn`、`FileLifecycle`、`NetworkSession`、`RemoteThreadCreation` 與 `DropAndExecute`（落地可執行檔後隨即執行）關聯鏈，並標示可信度 (`Confirmed` / `High` / `Estimated` / `Unknown`)。
- **安全 Artifacts 收集 (`-a`)**：
  - 保留原始目錄結構 (`files/<Drive>/...`)、計算 SHA256、防範 Path Traversal 與 ZIP Slip、保護系統關鍵目錄、處理鎖定/已刪除/超限檔案，並在 ZIP 內寫入 `manifest.json`。
- **高效能 Bounded Pipeline 與原子報告輸出**：
  - 使用 `Channel<RawEventItem>` 搭配 Backpressure 避免阻塞 ETW Consumer，記錄 `LostEvents` 與 `DroppedEvents` 並於結束時顯示警告。
  - 報告透過 `.tmp` 原子寫入，確保中斷時不會損毀 JSON。

---

## 系統需求

- **作業系統**: Windows 10 / 11 (x64)
- **執行環境**: [.NET 8.0 SDK / Runtime](https://dotnet.microsoft.com/download/dotnet/8.0) *（使用 Self-Contained 單一執行檔版本時無需預先安裝）*

---

## 建置與測試

```powershell
# 建置 Release 版本
dotnet build -c Release

# 執行單元與整合測試
dotnet test -c Release
```

---

## 使用說明

### 基本語法

```powershell
# 啟動並監控目標程式
TrackX.exe <target.exe> [options] [-- <target-args>]

# 附加至執行中的程序
TrackX.exe --pid <pid> [options]

# 檢查系統環境與 ETW 就緒狀態
TrackX.exe --diagnostics

# 列出所有支援的 ETW Providers
TrackX.exe --list-providers
```

### 權限模式說明 (`--mode`)

| 模式 | 未具備管理員權限時的行為 | 提權取消或失敗時 |
| --- | --- | --- |
| `--mode auto`（預設） | 在互動式終端機且未帶 `--no-elevate` 時，自動嘗試透過 UAC 取得管理員權限 | 自動降級為 `StandardUser (User-Space Fallback)` 模式 |
| `--mode admin` | 自動嘗試透過 UAC 取得管理員權限並以完整 ETW 執行 | 明確報錯並以 Exit Code `4` 結束 |
| `--mode user` | 不嘗試提權，直接以 `StandardUser` 使用者空間模式執行 | — |

### 命令列選項

| 參數 | 說明 |
| --- | --- |
| `<target.exe>` | 要啟動並監控的目標執行檔路徑。 |
| `--pid <pid>` | 附加至已執行中的程序 PID。 |
| `--duration <seconds>` | 在指定秒數後自動停止追蹤並輸出報告。 |
| `--mode <auto\|admin\|user>` | 選擇權限模式（預設：`auto`）。 |
| `--no-elevate` | 在 `auto` 模式下不彈出 UAC 提權提示，直接以目前權限執行。 |
| `--args <string>` | 傳遞給目標執行檔的命令列參數（亦可使用 `-- <args>`）。 |
| `-o, --output <path>` | 指定輸出的 JSON 報告路徑（預設：`proc_report.json`）。 |
| `-a, --artifacts <path>` | 啟用成品備份，並指定輸出的 ZIP 檔案路徑。 |
| `--format <json>` | 輸出格式（目前支援 `json`）。 |
| `-v, --verbose` | 詳細模式，在主控台即時顯示事件（含節流保護）。 |
| `-q, --quiet` | 安靜模式，隱藏橫幅與摘要輸出。 |
| `--buffer-mb <mb>` | 設定 ETW Session 緩衝區大小（`4..1024` MB，預設：`64`）。 |
| `--filter-level <level>` | 雜訊過濾等級：`none`、`standard`（預設）或 `strict`。 |
| `--high-signal` | 等同 `--filter-level strict`（過濾 `Read`、`Query*`、`Close`、`OpenKey`、`Module:Unload`、`TCP_Send/Receive` 等高頻雜訊事件）。 |
| `--no-filter` | 等同 `--filter-level none`（停用內建雜訊過濾器與事件合併）。 |
| `--no-coalesce` | 停用 `Events[]` 中重複相同事件的合併（`RepeatCount`）。 |
| `--no-events` | 略過輸出原始 `Events[]` 陣列（僅保留彙整後的 `FileActivities`、`RegistryActivities`、`NetworkActivities`、`Correlations` 等）。 |
| `--only <cats>` | 僅啟用指定類別（以逗號分隔：`process,filesystem,registry,network,threads,modules,memory,alpc,mapview,security,powershell,services`）。 |
| `--no-process` / `--no-filesystem` / `--no-registry` / `--no-network` / `--no-threads` / `--no-modules` | 單獨停用預設開啟的監控類別。 |
| `--exclude-path <pats>` | 排除符合萬用字元 (`*`) 的檔案或註冊表路徑（可用逗號分隔或重複指定）。 |
| `--include-path <pats>` | 僅保留符合萬用字元 (`*`) 的檔案或註冊表路徑。 |
| `--exclude-event <pats>` | 排除符合格式的 `EventType`（例如：`File:Read,Module:*`）。 |
| `--exclude-process <names>` | 排除指定程序名稱的事件（例如：`conhost.exe`）。 |
| `--process` | 啟用程序建立/結束追蹤（預設開啟）。 |
| `--filesystem` | 啟用檔案系統 I/O 追蹤（預設開啟）。 |
| `--registry` | 啟用註冊表活動追蹤（預設開啟）。 |
| `--network` | 啟用 TCP/UDP/DNS/HTTP/TLS 追蹤（預設開啟）。 |
| `--threads` | 啟用執行緒建立/結束追蹤（預設開啟）。 |
| `--modules` | 啟用 DLL/驅動程式載入/卸載追蹤（預設開啟）。 |
| `--memory` | 啟用 `VirtualAlloc` / `VirtualFree` 追蹤。 |
| `--alpc` | 啟用 ALPC、WMI 與 RPC IPC 追蹤。 |
| `--mapview` | 啟用 `FileIOMapFile` 記憶體映射追蹤。 |
| `--security` | 啟用 AMSI 與 Security Auditing Provider。 |
| `--powershell` | 啟用 PowerShell Operational / Script Block 事件。 |
| `--services` | 啟用 Service Control Manager 與 Task Scheduler 事件。 |
| `--all` | 啟用上述所有監控類別。 |
| `--paranoid` | 啟用所有監控類別與最詳細追蹤模式。 |
| `--admin` | 以 `runas` 啟動目標程式。 |
| `--diagnostics` | 執行系統環境與 ETW 權限診斷。 |
| `--list-providers` | 列出所有支援的 ETW Providers 與 GUID。 |
| `--version` | 顯示版本資訊。 |
| `-h, --help` | 顯示說明訊息。 |

### 使用範例

```powershell
# 1. 以預設 auto 模式監控程式 30 秒，輸出報告與成品 ZIP，並開啟全部類別
.\TrackX.exe C:\samples\sample.exe --duration 30 -o report.json -a artifacts.zip --all -v

# 2. 明確要求系統管理員完整 ETW 模式（傳遞參數給目標程式）
.\TrackX.exe C:\Windows\System32\cmd.exe --mode admin -o cmd_report.json -- /c whoami

# 3. 以無管理員使用者空間模式附加至現有程序
.\TrackX.exe --pid 1234 --mode user --duration 15 -o attach_report.json

# 4. 執行系統環境診斷
.\TrackX.exe --diagnostics
```

---

## JSON Report 2.0 格式

報告採用 **UTC ISO 8601** 時間格式與原子寫入，並內建 `ReportWriter.DetectSchemaVersion` / `ReportWriter.MigrateV1ToV2` 支援舊版 v1.0 報告識別與遷移。

### 報告架構摘要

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

## Artifacts ZIP 結構

啟用 `-a <file.zip>` 時，成品壓縮檔包含：
- `files/<Drive>/<OriginalRelativePath>`：保留原始路徑結構並過濾系統關鍵目錄與路徑穿越序列。
- `manifest.json`：記錄每個檔案的 `ZipEntry`、`OriginalPath`、`SizeBytes`、`Sha256`、`SourcePid`、`SourceProcessInstanceId`、`EventType`、`FirstSeenUtc`、`LastSeenUtc`、`CaptureTimeUtc` 與 `Status`（`Collected`、`DeletedBeforeCapture`、`LockedTimeout`、`SkippedTooLarge`、`SkippedPathTraversal` 等）。

---

## 專案架構

- `TrackX.Core`：核心領域模型、Windows Native P/Invoke、ETW Session 管理、Bounded Event Pipeline、各子系統 Tracker、Correlation Engine、Artifacts Manager、Diagnostics 與 Report Writer。
- `TrackX`：CLI 進入點、參數解析、UAC 模式切換與即時主控台輸出。
- `TrackX.Tests`：xUnit 單元與整合測試套件。

---

## 已知限制與權限說明

1. **Kernel ETW 權限**：NT Kernel Logger 與多數 ETW Providers 必須以系統管理員權限執行。無管理員權限時，僅能取得程序樹輪詢、TCP Table 狀態、程序 Metadata 與主控台輸出。
2. **Security Auditing Provider**：`Microsoft-Windows-Security-Auditing` 在一般管理員權限下仍可能因缺少 `SYSTEM` / `SeSecurityPrivilege` 而無法訂閱；TrackX 會將錯誤記錄至 `Diagnostics.ProviderErrors` 並繼續其餘追蹤。
3. **跨程序 PEB 讀取**：目前僅針對可取得 `PROCESS_VM_READ` 的 64 位元程序嘗試讀取 `WorkingDirectory` 與安全的環境變數 Metadata；對受保護程序或不同位元架構程序會略過而不推測。
4. **瞬態與獨占檔案**：若目標程式在建立檔案後極短時間內刪除或持續獨占鎖定，`ArtifactManager` 會於報告中誠實標記為 `DeletedBeforeCapture` 或 `LockedTimeout`。

---

## 安全性警告

本工具用於執行並分析目標程式，其中可能包含惡意軟體。請務必在安全、隔離的環境（如虛擬機或沙箱）中使用，避免對主要系統造成損害。

## 授權

本專案採用 MIT 授權。
