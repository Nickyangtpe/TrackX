using TrackX.Core.Models;

namespace TrackX.Core.Filtering;

public static class EventFilter
{
    private static readonly string[] AlwaysNoisyPaths =
    {
        @"\AppData\Local\D3DSCache",
        @"\AppData\LocalLow\Intel\ShaderCache",
        @"\AppData\LocalLow\NVIDIA\PerDriverVersion\DXCache",
        @"\AppData\Local\AMD\DxCache",
        @"\AppData\Local\IconCache.db",
        @"\Windows\Fonts\",
        @"\Windows\Globalization\",
        @"\Windows\Assembly\"
    };

    private static readonly string[] SystemBinaryDirectories =
    {
        @"\Windows\System32\",
        @"\Windows\SysWOW64\",
        @"\Windows\WinSxS\",
        @"\Windows\Microsoft.NET\"
    };

    private static readonly string[] SystemAssetExtensions =
    {
        ".nls", ".nlx", ".mun", ".sdb", ".ttf", ".ttc", ".otf", ".icu"
    };

    private static readonly string[] NoisyRegistrySubstrings =
    {
        @"\Cryptography\OID\",
        @"\EnterpriseCertificates\",
        @"\Services\Crypt32\",
        @"\Direct3D",
        @"\DirectX",
        @"\Avalon.Graphics",
        @"\Control\Nls\",
        @"\MUI\Settings",
        @"\Microsoft\CTF\",
        @"\CLSID\",
        @"\Interface\",
        @"\TypeLib\"
    };

    private static readonly HashSet<string> StrictChatterEventTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "File:Read",
        "File:Close",
        "File:Flush",
        "File:DirEnum",
        "File:QueryInfo",
        "File:OperationEnd",
        "Registry:OpenKey",
        "Registry:CloseKey",
        "Registry:QueryValue",
        "Registry:QueryKey",
        "Registry:EnumerateKey",
        "Registry:EnumerateValue",
        "Registry:KCBCreate",
        "Registry:KCBDelete",
        "Module:Unload",
        "Thread:Start",
        "Thread:Exit",
        "Net:TCP_Send",
        "Net:TCP_Receive",
        "Memory:VirtualFree"
    };

    public static bool ShouldFilterEvent(RawEventItem raw, string? processName, string? normalizedTarget, MonitorConfig config)
    {
        // 1. Optional process exclusion
        if (config.ExcludeProcesses.Count > 0 && !string.IsNullOrEmpty(processName))
        {
            foreach (var pat in config.ExcludeProcesses)
            {
                if (MatchesPattern(processName, pat))
                    return true;
            }
        }

        // 2. Optional event type exclusion (supports exact or wildcard like "Module:*", "Registry:Query*")
        if (config.ExcludeEvents.Count > 0 && !string.IsNullOrEmpty(raw.EventType))
        {
            foreach (var pat in config.ExcludeEvents)
            {
                if (MatchesPattern(raw.EventType, pat))
                    return true;
            }
        }

        // 3. Optional path include/exclude filters (applied when target path/key is available)
        if (!string.IsNullOrEmpty(normalizedTarget))
        {
            if (config.IncludePaths.Count > 0)
            {
                bool matched = false;
                foreach (var pat in config.IncludePaths)
                {
                    if (MatchesPattern(normalizedTarget, pat))
                    {
                        matched = true;
                        break;
                    }
                }
                if (!matched)
                    return true;
            }

            if (config.ExcludePaths.Count > 0)
            {
                foreach (var pat in config.ExcludePaths)
                {
                    if (MatchesPattern(normalizedTarget, pat))
                        return true;
                }
            }
        }

        // 4. Built-in filter level
        var effectiveLevel = !config.EnableFilter ? FilterLevel.None : config.FilterLevel;
        if (effectiveLevel == FilterLevel.None)
            return false;

        if (ShouldFilterEvent(raw.Category, normalizedTarget, true))
            return true;

        if (effectiveLevel == FilterLevel.Strict && StrictChatterEventTypes.Contains(raw.EventType))
            return true;

        return false;
    }

    public static bool MatchesPattern(string value, string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return false;

        if (!pattern.Contains('*'))
            return value.Contains(pattern, StringComparison.OrdinalIgnoreCase);

        // Simple wildcard matching (* matches any sequence)
        var parts = pattern.Split('*', StringSplitOptions.None);
        int pos = 0;
        for (int i = 0; i < parts.Length; i++)
        {
            string part = parts[i];
            if (part.Length == 0) continue;

            if (i == 0 && !pattern.StartsWith('*'))
            {
                if (!value.StartsWith(part, StringComparison.OrdinalIgnoreCase))
                    return false;
                pos = part.Length;
            }
            else if (i == parts.Length - 1 && !pattern.EndsWith('*'))
            {
                return value.Length - pos >= part.Length &&
                       value.EndsWith(part, StringComparison.OrdinalIgnoreCase);
            }
            else
            {
                int idx = value.IndexOf(part, pos, StringComparison.OrdinalIgnoreCase);
                if (idx < 0) return false;
                pos = idx + part.Length;
            }
        }
        return true;
    }

    public static bool ShouldFilterEvent(EventCategory category, string? target, bool filterEnabled)
    {
        if (!filterEnabled || string.IsNullOrEmpty(target))
            return false;

        return category switch
        {
            EventCategory.FileSystem => IsNoisyFileEvent(target),
            EventCategory.Module => IsNoisyModuleEvent(target),
            EventCategory.Registry => IsNoisyRegistryEvent(target),
            _ => false
        };
    }

    public static bool IsNoisyFileEvent(string path)
    {
        if (string.IsNullOrEmpty(path)) return true;

        foreach (var p in AlwaysNoisyPaths)
        {
            if (path.Contains(p, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        foreach (var ext in SystemAssetExtensions)
        {
            if (path.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        // Only filter .dll/.res/.dat if inside Windows system directories, NOT in user/temp/appdata
        if (IsInSystemDirectory(path) &&
            (path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
             path.EndsWith(".res", StringComparison.OrdinalIgnoreCase) ||
             path.EndsWith(".dat", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    public static bool IsNoisyModuleEvent(string path)
    {
        if (string.IsNullOrEmpty(path)) return true;
        return IsInSystemDirectory(path) && path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsNoisyRegistryEvent(string keyPath)
    {
        if (string.IsNullOrEmpty(keyPath)) return true;

        foreach (var sub in NoisyRegistrySubstrings)
        {
            if (keyPath.Contains(sub, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    public static bool IsProtectedSystemPathForArtifact(string path)
    {
        if (string.IsNullOrEmpty(path)) return true;

        if (IsInSystemDirectory(path))
            return true;

        foreach (var p in AlwaysNoisyPaths)
        {
            if (path.Contains(p, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool IsInSystemDirectory(string path)
    {
        foreach (var sys in SystemBinaryDirectories)
        {
            if (path.Contains(sys, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}
