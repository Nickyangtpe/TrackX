using System.Collections.Concurrent;
using TrackX.Core.Models;
using TrackX.Core.Native;

namespace TrackX.Core.Tracking;

public sealed class FileTracker
{
    private readonly ConcurrentDictionary<string, FileActivityRecord> _activities = new();
    private readonly ConcurrentDictionary<string, string> _fileObjectToActivity = new();
    private readonly ConcurrentDictionary<string, string> _fileKeyToPath = new();
    private readonly ConcurrentDictionary<string, string> _procPathToActivity = new();
    private readonly ConcurrentDictionary<string, (string ActivityId, DateTime StartUtc)> _pendingIrps = new();
    private long _sequence;

    public void RegisterFileKeyPath(string? fileKey, string? rawPath)
    {
        if (string.IsNullOrEmpty(fileKey) || string.IsNullOrEmpty(rawPath)) return;
        string norm = WindowsNative.NormalizeNtPath(rawPath);
        if (!string.IsNullOrEmpty(norm))
            _fileKeyToPath[fileKey] = norm;
    }

    public (string? ActivityId, double? DurationMs) CompleteIrp(string? irpPtr, string? ntStatus, DateTime endTimeUtc)
    {
        if (string.IsNullOrEmpty(irpPtr)) return (null, null);
        if (!_pendingIrps.TryRemove(irpPtr, out var pending)) return (null, null);

        double durationMs = Math.Max(0, (endTimeUtc - pending.StartUtc).TotalMilliseconds);
        if (_activities.TryGetValue(pending.ActivityId, out var rec))
        {
            lock (rec)
            {
                if (!string.IsNullOrEmpty(ntStatus))
                    rec.LastNtStatus = ntStatus;
                if (endTimeUtc > rec.LastSeenUtc)
                    rec.LastSeenUtc = endTimeUtc;
            }
        }
        return (pending.ActivityId, durationMs);
    }

    public FileActivityRecord? RecordFileEvent(
        string processInstanceId,
        int pid,
        string operation,
        string? rawPath,
        string? fileObject,
        string? fileKey,
        long ioSize,
        string? ntStatus,
        DateTime timestampUtc,
        string? newPath = null,
        string? irpPtr = null)
    {
        string normalizedPath = WindowsNative.NormalizeNtPath(rawPath);

        if (!string.IsNullOrEmpty(fileKey) && !string.IsNullOrEmpty(normalizedPath))
            _fileKeyToPath[fileKey] = normalizedPath;
        else if (!string.IsNullOrEmpty(fileKey) && string.IsNullOrEmpty(normalizedPath))
        {
            if (_fileKeyToPath.TryGetValue(fileKey, out var cachedPath))
                normalizedPath = cachedPath;
        }

        FileActivityRecord? record = null;

        // 1. Try correlating by FileObject
        if (!string.IsNullOrEmpty(fileObject))
        {
            string objKey = $"{processInstanceId}|{fileObject}";
            if (_fileObjectToActivity.TryGetValue(objKey, out var actId))
                _activities.TryGetValue(actId, out record);
        }

        // 2. Fallback to (ProcessInstanceId, Path)
        if (record == null && !string.IsNullOrEmpty(normalizedPath))
        {
            string pathKey = $"{processInstanceId}|{normalizedPath.ToLowerInvariant()}";
            if (_procPathToActivity.TryGetValue(pathKey, out var actId))
                _activities.TryGetValue(actId, out record);
        }

        if (record == null && string.IsNullOrEmpty(normalizedPath) && string.IsNullOrEmpty(fileObject))
            return null;

        if (record == null)
        {
            string id = $"file_{Interlocked.Increment(ref _sequence)}";
            record = new FileActivityRecord
            {
                FileActivityId = id,
                ProcessInstanceId = processInstanceId,
                ProcessId = pid,
                FileObject = fileObject,
                FileKey = fileKey,
                CurrentPath = string.IsNullOrEmpty(normalizedPath) ? $"<FileObject:{fileObject}>" : normalizedPath,
                FirstSeenUtc = timestampUtc,
                LastSeenUtc = timestampUtc
            };
            _activities[id] = record;
        }

        lock (record)
        {
            if (!string.IsNullOrEmpty(normalizedPath) &&
                record.CurrentPath.StartsWith("<FileObject:", StringComparison.Ordinal))
            {
                record.CurrentPath = normalizedPath;
            }

            if (!string.IsNullOrEmpty(fileObject))
            {
                record.FileObject ??= fileObject;
                _fileObjectToActivity[$"{processInstanceId}|{fileObject}"] = record.FileActivityId;
            }

            if (!string.IsNullOrEmpty(fileKey))
                record.FileKey ??= fileKey;

            if (!string.IsNullOrEmpty(record.CurrentPath) &&
                !record.CurrentPath.StartsWith("<FileObject:", StringComparison.Ordinal))
            {
                _procPathToActivity[$"{processInstanceId}|{record.CurrentPath.ToLowerInvariant()}"] = record.FileActivityId;
            }

            if (!record.Operations.Contains(operation))
                record.Operations.Add(operation);

            record.EventCount++;
            if (timestampUtc < record.FirstSeenUtc) record.FirstSeenUtc = timestampUtc;
            if (timestampUtc > record.LastSeenUtc) record.LastSeenUtc = timestampUtc;

            if (!string.IsNullOrEmpty(ntStatus))
                record.LastNtStatus = ntStatus;

            if (!string.IsNullOrEmpty(irpPtr))
                _pendingIrps[irpPtr] = (record.FileActivityId, timestampUtc);

            switch (operation)
            {
                case "Create":
                case "CreateNew":
                    record.WasCreated = true;
                    break;
                case "Write":
                    record.WasModified = true;
                    if (ioSize > 0) record.TotalWriteBytes += ioSize;
                    break;
                case "Read":
                    if (ioSize > 0) record.TotalReadBytes += ioSize;
                    break;
                case "Delete":
                case "SetDelete":
                    record.WasDeleted = true;
                    break;
                case "Rename":
                    record.WasRenamed = true;
                    string normNew = WindowsNative.NormalizeNtPath(newPath);
                    if (!string.IsNullOrEmpty(normNew) &&
                        !string.Equals(normNew, record.CurrentPath, StringComparison.OrdinalIgnoreCase))
                    {
                        if (!record.PreviousPaths.Contains(record.CurrentPath))
                            record.PreviousPaths.Add(record.CurrentPath);
                        record.CurrentPath = normNew;
                        _procPathToActivity[$"{processInstanceId}|{normNew.ToLowerInvariant()}"] = record.FileActivityId;
                    }
                    break;
                case "Close":
                    if (!string.IsNullOrEmpty(fileObject))
                        _fileObjectToActivity.TryRemove($"{processInstanceId}|{fileObject}", out _);
                    break;
            }
        }

        return record;
    }

    public string? ResolvePathForFileObject(string processInstanceId, string? fileObject, string? fileKey)
    {
        if (!string.IsNullOrEmpty(fileObject) &&
            _fileObjectToActivity.TryGetValue($"{processInstanceId}|{fileObject}", out var actId) &&
            _activities.TryGetValue(actId, out var rec) &&
            !rec.CurrentPath.StartsWith("<FileObject:", StringComparison.Ordinal))
        {
            return rec.CurrentPath;
        }

        if (!string.IsNullOrEmpty(fileKey) && _fileKeyToPath.TryGetValue(fileKey, out var path))
            return path;

        return null;
    }

    public IReadOnlyList<FileActivityRecord> GetAllActivities()
    {
        return _activities.Values
            .OrderBy(a => a.FirstSeenUtc)
            .ToList();
    }
}
