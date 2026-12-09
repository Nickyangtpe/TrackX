using TrackX.Core.Tracking;
using Xunit;

namespace TrackX.Tests;

public class FileTrackerTests
{
    [Fact]
    public void FileObjectCorrelation_LinksCreateWriteRenameDeleteClose()
    {
        var tracker = new FileTracker();
        var t0 = DateTime.UtcNow;
        string procId = "p100_1";
        string fileObj = "0xFFFFA001";

        var r1 = tracker.RecordFileEvent(procId, 100, "Create", @"\??\C:\Temp\a.tmp", fileObj, "0x111", 0, "0x00000000", t0);
        var r2 = tracker.RecordFileEvent(procId, 100, "Write", null, fileObj, "0x111", 4096, "0x00000000", t0.AddMilliseconds(5));
        var r3 = tracker.RecordFileEvent(procId, 100, "Write", null, fileObj, "0x111", 1024, "0x00000000", t0.AddMilliseconds(10));
        var r4 = tracker.RecordFileEvent(procId, 100, "Read", null, fileObj, "0x111", 512, "0x00000000", t0.AddMilliseconds(15));
        var r5 = tracker.RecordFileEvent(procId, 100, "Rename", null, fileObj, "0x111", 0, "0x00000000", t0.AddMilliseconds(20), @"C:\Temp\b.exe");
        var r6 = tracker.RecordFileEvent(procId, 100, "Delete", null, fileObj, "0x111", 0, "0x00000000", t0.AddMilliseconds(25));
        var r7 = tracker.RecordFileEvent(procId, 100, "Close", null, fileObj, "0x111", 0, "0x00000000", t0.AddMilliseconds(30));

        Assert.NotNull(r1);
        Assert.Same(r1, r2);
        Assert.Same(r1, r5);
        Assert.Same(r1, r7);

        Assert.Equal(@"C:\Temp\b.exe", r1!.CurrentPath);
        Assert.Contains(@"C:\Temp\a.tmp", r1.PreviousPaths);
        Assert.Equal(5120, r1.TotalWriteBytes);
        Assert.Equal(512, r1.TotalReadBytes);
        Assert.True(r1.WasCreated);
        Assert.True(r1.WasModified);
        Assert.True(r1.WasRenamed);
        Assert.True(r1.WasDeleted);
        Assert.Equal(7, r1.EventCount);
    }

    [Fact]
    public void IrpCompletion_CalculatesDurationAndUpdatesNtStatus()
    {
        var tracker = new FileTracker();
        var t0 = DateTime.UtcNow;
        var rec = tracker.RecordFileEvent("p100_1", 100, "Write", @"C:\Temp\io.bin", "0xF1", "0xK1", 1024, null, t0, null, "0xIRP1");
        Assert.NotNull(rec);

        var (actId, durationMs) = tracker.CompleteIrp("0xIRP1", "0x00000000", t0.AddMilliseconds(12));
        Assert.Equal(rec!.FileActivityId, actId);
        Assert.NotNull(durationMs);
        Assert.True(durationMs!.Value >= 11.5);
        Assert.Equal("0x00000000", rec.LastNtStatus);
    }
}
