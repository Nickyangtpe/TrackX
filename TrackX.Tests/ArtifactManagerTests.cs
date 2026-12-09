using System.IO.Compression;
using TrackX.Core.Artifacts;
using TrackX.Core.Models;
using Xunit;

namespace TrackX.Tests;

public class ArtifactManagerTests : IDisposable
{
    private readonly string _tempDir;

    public ArtifactManagerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "TrackX_Tests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task Capture_PreservesStructureComputesSha256AndHandlesFailures()
    {
        string subDir = Path.Combine(_tempDir, "drop", "sub");
        Directory.CreateDirectory(subDir);
        string sampleFile = Path.Combine(subDir, "payload.txt");
        await File.WriteAllTextAsync(sampleFile, "hello artifact content");

        string missingFile = Path.Combine(subDir, "deleted.bin");
        string traversalPath = Path.Combine(_tempDir, "..", "..", "Windows", "System32", "cmd.exe");

        string bigFile = Path.Combine(subDir, "huge.bin");
        await File.WriteAllBytesAsync(bigFile, new byte[2048]);

        string lockedFile = Path.Combine(subDir, "locked.dat");
        await File.WriteAllTextAsync(lockedFile, "locked");

        string zipPath = Path.Combine(_tempDir, "artifacts.zip");

        using var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        await using (var mgr = new ArtifactManager(zipPath, maxFileSizeBytes: 1024))
        {
            mgr.RequestCapture(sampleFile, 100, "p100_1", "File:Create", DateTime.UtcNow);
            mgr.RequestCapture(missingFile, 100, "p100_1", "File:Delete", DateTime.UtcNow);
            mgr.RequestCapture(traversalPath, 100, "p100_1", "File:Create", DateTime.UtcNow);
            mgr.RequestCapture(bigFile, 100, "p100_1", "File:Create", DateTime.UtcNow);
            mgr.RequestCapture(lockedFile, 100, "p100_1", "File:Create", DateTime.UtcNow);

            await mgr.FinalizeAsync(TimeSpan.FromSeconds(10));

            var records = mgr.GetRecords();
            var collected = records.Single(r => r.OriginalPath == sampleFile);
            Assert.Equal(nameof(ArtifactStatus.Collected), collected.Status);
            Assert.False(string.IsNullOrEmpty(collected.Sha256));
            Assert.StartsWith("files/", collected.ZipEntry);
            Assert.Contains("drop/sub/payload.txt", collected.ZipEntry);

            var deleted = records.Single(r => r.OriginalPath == missingFile);
            Assert.Equal(nameof(ArtifactStatus.DeletedBeforeCapture), deleted.Status);

            var traversal = records.Single(r => r.OriginalPath == traversalPath);
            Assert.Equal(nameof(ArtifactStatus.SkippedPathTraversal), traversal.Status);

            var tooLarge = records.Single(r => r.OriginalPath == bigFile);
            Assert.Equal(nameof(ArtifactStatus.SkippedTooLarge), tooLarge.Status);

            var locked = records.Single(r => r.OriginalPath == lockedFile);
            Assert.Equal(nameof(ArtifactStatus.LockedTimeout), locked.Status);
        }

        using var zip = ZipFile.OpenRead(zipPath);
        Assert.Contains(zip.Entries, e => e.FullName == "manifest.json");
        Assert.Contains(zip.Entries, e => e.FullName.EndsWith("drop/sub/payload.txt"));
        Assert.DoesNotContain(zip.Entries, e => e.FullName.Contains(".."));
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, true); } catch { }
    }
}
