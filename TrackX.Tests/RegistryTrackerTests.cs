using TrackX.Core.Tracking;
using Xunit;

namespace TrackX.Tests;

public class RegistryTrackerTests
{
    [Fact]
    public void NormalizeRegistryPath_HandlesMachineWow64AndUser()
    {
        var (hklm, view64) = RegistryTracker.NormalizeRegistryPath(@"\REGISTRY\MACHINE\SOFTWARE\Test");
        Assert.Equal(@"HKLM\SOFTWARE\Test", hklm);
        Assert.Equal("64-bit", view64);

        var (wow, view32) = RegistryTracker.NormalizeRegistryPath(@"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Test");
        Assert.Equal(@"HKLM\SOFTWARE\WOW6432Node\Test", wow);
        Assert.Equal("32-bit (WOW64)", view32);

        var (hkcu, _) = RegistryTracker.NormalizeRegistryPath(@"\REGISTRY\USER\S-1-5-21-123\Software\App", "S-1-5-21-123");
        Assert.Equal(@"HKCU\Software\App", hkcu);

        var (hku, _) = RegistryTracker.NormalizeRegistryPath(@"\REGISTRY\USER\S-1-5-18\Software\App", "S-1-5-21-123");
        Assert.Equal(@"HKU\S-1-5-18\Software\App", hku);
    }

    [Fact]
    public void HandleResolution_LinksCreateKeyAndSetValueDeleteKey()
    {
        var tracker = new RegistryTracker();
        var t0 = DateTime.UtcNow;
        string procId = "p100_1";
        string handle = "0x9001";

        var create = tracker.RecordRegistryEvent(procId, 100, "CreateKey", @"\REGISTRY\MACHINE\SOFTWARE\TrackXTest", handle, null, null, null, "0x00000000", t0);
        var setVal = tracker.RecordRegistryEvent(procId, 100, "SetValue", null, handle, "Enabled", "REG_DWORD", "1", "0x00000000", t0.AddMilliseconds(5));
        var query = tracker.RecordRegistryEvent(procId, 100, "QueryValue", null, handle, "Enabled", null, null, "0x00000000", t0.AddMilliseconds(10));
        var del = tracker.RecordRegistryEvent(procId, 100, "DeleteKey", null, handle, null, null, null, "0x00000000", t0.AddMilliseconds(15));

        Assert.NotNull(create);
        Assert.NotNull(setVal);
        Assert.NotNull(query);
        Assert.NotNull(del);
        Assert.Equal(@"HKLM\SOFTWARE\TrackXTest", setVal!.NormalizedPath);
        Assert.Equal("Enabled", setVal.ValueName);
        Assert.Equal(@"HKLM\SOFTWARE\TrackXTest", del!.NormalizedPath);
    }
}
