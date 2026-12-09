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
