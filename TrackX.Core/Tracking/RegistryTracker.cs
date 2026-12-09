using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Principal;
using TrackX.Core.Models;

namespace TrackX.Core.Tracking;

public sealed class RegistryTracker
{
    private readonly ConcurrentDictionary<string, RegistryActivityRecord> _activities = new();
    private readonly ConcurrentDictionary<string, string> _handleToPath = new();
    private readonly string? _currentUserSid;
    private long _sequence;

    public RegistryTracker()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            try
            {
                using var id = WindowsIdentity.GetCurrent();
                _currentUserSid = id.User?.Value;
            }
            catch { }
        }
    }

    public void RegisterKeyHandle(string processInstanceId, string? keyHandle, string? rawPath)
    {
        if (string.IsNullOrEmpty(keyHandle) || string.IsNullOrEmpty(rawPath))
            return;

        var (norm, _) = NormalizeRegistryPath(rawPath, _currentUserSid);
        if (!string.IsNullOrEmpty(norm))
            _handleToPath[$"{processInstanceId}|{keyHandle}"] = norm;
    }

    public void ReleaseKeyHandle(string processInstanceId, string? keyHandle)
    {
        if (!string.IsNullOrEmpty(keyHandle))
            _handleToPath.TryRemove($"{processInstanceId}|{keyHandle}", out _);
    }

    public string? ResolveKeyHandle(string processInstanceId, string? keyHandle)
    {
        if (string.IsNullOrEmpty(keyHandle)) return null;
        _handleToPath.TryGetValue($"{processInstanceId}|{keyHandle}", out var path);
        return path;
    }

    public RegistryActivityRecord? RecordRegistryEvent(
        string processInstanceId,
        int pid,
        string operation,
        string? rawPath,
        string? keyHandle,
        string? valueName,
        string? valueType,
        string? valueDataPreview,
        string? status,
        DateTime timestampUtc)
    {
        string resolvedRaw = rawPath ?? string.Empty;
        if (string.IsNullOrWhiteSpace(resolvedRaw) && !string.IsNullOrEmpty(keyHandle))
        {
            if (_handleToPath.TryGetValue($"{processInstanceId}|{keyHandle}", out var cached))
                resolvedRaw = cached;
        }

        if (string.IsNullOrWhiteSpace(resolvedRaw))
            return null;

        var (normalizedPath, view) = NormalizeRegistryPath(resolvedRaw, _currentUserSid);

        if (!string.IsNullOrEmpty(keyHandle) && (operation == "CreateKey" || operation == "OpenKey"))
            _handleToPath[$"{processInstanceId}|{keyHandle}"] = normalizedPath;
        else if (!string.IsNullOrEmpty(keyHandle) && operation == "CloseKey")
            _handleToPath.TryRemove($"{processInstanceId}|{keyHandle}", out _);

        string aggKey = $"{processInstanceId}|{operation}|{normalizedPath.ToLowerInvariant()}|{valueName?.ToLowerInvariant() ?? ""}";

        var record = _activities.GetOrAdd(aggKey, _ => new RegistryActivityRecord
        {
            RegistryActivityId = $"reg_{Interlocked.Increment(ref _sequence)}",
            ProcessInstanceId = processInstanceId,
            ProcessId = pid,
            NormalizedPath = normalizedPath,
            RawPath = resolvedRaw,
            RegistryView = view,
            ValueName = valueName,
            ValueType = valueType,
            ValueDataPreview = valueDataPreview,
            Operation = operation,
            Status = status,
            FirstSeenUtc = timestampUtc,
            LastSeenUtc = timestampUtc,
            EventCount = 0
        });

        lock (record)
        {
            record.EventCount++;
            if (timestampUtc < record.FirstSeenUtc) record.FirstSeenUtc = timestampUtc;
            if (timestampUtc > record.LastSeenUtc) record.LastSeenUtc = timestampUtc;
            if (!string.IsNullOrEmpty(status)) record.Status = status;
            if (!string.IsNullOrEmpty(valueType)) record.ValueType = valueType;
            if (!string.IsNullOrEmpty(valueDataPreview)) record.ValueDataPreview = valueDataPreview;
        }

        return record;
    }

    public static (string NormalizedPath, string View) NormalizeRegistryPath(string rawPath, string? currentUserSid = null)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            return (string.Empty, "Unknown");

        string p = rawPath.Trim();
        string view = p.Contains(@"\WOW6432Node", StringComparison.OrdinalIgnoreCase) ? "32-bit (WOW64)" : "64-bit";

        if (p.StartsWith(@"\REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
            p = @"HKLM\" + p[@"\REGISTRY\MACHINE\".Length..];
        else if (p.Equals(@"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase))
            p = "HKLM";
        else if (p.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
        {
            string rest = p[@"\REGISTRY\USER\".Length..];
            if (!string.IsNullOrEmpty(currentUserSid) &&
                rest.StartsWith(currentUserSid + @"\", StringComparison.OrdinalIgnoreCase))
            {
                p = @"HKCU\" + rest[(currentUserSid.Length + 1)..];
            }
            else if (!string.IsNullOrEmpty(currentUserSid) &&
                     rest.Equals(currentUserSid, StringComparison.OrdinalIgnoreCase))
            {
                p = "HKCU";
            }
            else
            {
                p = @"HKU\" + rest;
            }
        }
        else if (p.Equals(@"\REGISTRY\USER", StringComparison.OrdinalIgnoreCase))
            p = "HKU";

        return (p, view);
    }

    public IReadOnlyList<RegistryActivityRecord> GetAllActivities()
    {
        return _activities.Values
            .OrderBy(a => a.FirstSeenUtc)
            .ToList();
    }
}
