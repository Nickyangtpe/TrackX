using TrackX.Core.Tracking;
using Xunit;

namespace TrackX.Tests;

public class ProcessTrackerTests
{
    [Fact]
    public void MultiGenerationTree_ReconstructsCorrectly()
    {
        var tracker = new ProcessTracker();
        var t0 = DateTime.UtcNow;

        var root = tracker.RegisterRootProcess(100, 1, "root.exe", @"C:\app\root.exe", "root.exe", @"C:\app", t0);
        var child = tracker.HandleProcessStart(200, 100, "cmd.exe", @"C:\Windows\System32\cmd.exe", "cmd.exe /c sub.exe", 1, t0.AddMilliseconds(10));
        var grandchild = tracker.HandleProcessStart(300, 200, "sub.exe", @"C:\app\sub.exe", "sub.exe", 1, t0.AddMilliseconds(20));

        Assert.NotNull(child);
        Assert.NotNull(grandchild);
        Assert.Equal(root.InstanceId, child!.ParentInstanceId);
        Assert.Equal(child.InstanceId, grandchild!.ParentInstanceId);
        Assert.Equal("Confirmed", grandchild.ParentRelationshipStatus);

        var tree = tracker.BuildProcessTree();
        Assert.Single(tree);
        Assert.Equal(100, tree[0].Pid);
        Assert.Single(tree[0].Children);
        Assert.Equal(200, tree[0].Children[0].Pid);
        Assert.Single(tree[0].Children[0].Children);
        Assert.Equal(300, tree[0].Children[0].Children[0].Pid);
    }

    [Fact]
    public void PidReuse_CreatesDistinctInstancesWithoutCollision()
    {
        var tracker = new ProcessTracker();
        var t0 = DateTime.UtcNow;

        var root = tracker.RegisterRootProcess(100, 1, "root.exe", @"C:\root.exe", "root.exe", null, t0);
        var first = tracker.HandleProcessStart(555, 100, "first.exe", @"C:\first.exe", "first.exe", 1, t0.AddMilliseconds(5));
        Assert.NotNull(first);

        var stopped = tracker.HandleProcessStop(555, 0, t0.AddMilliseconds(50));
        Assert.NotNull(stopped);
        Assert.True(stopped!.HasExited);
        Assert.Equal(0, stopped.ExitCode);

        // PID 555 is reused by a completely different process
        var second = tracker.HandleProcessStart(555, 100, "second.exe", @"C:\second.exe", "second.exe", 1, t0.AddMilliseconds(100));
        Assert.NotNull(second);
        Assert.NotEqual(first!.InstanceId, second!.InstanceId);
        Assert.Equal("second.exe", second.Name);

        var resolved = tracker.ResolveProcess(555, t0.AddMilliseconds(110));
        Assert.Equal(second.InstanceId, resolved?.InstanceId);
        Assert.Equal(3, tracker.TotalTrackedCount);
    }

    [Fact]
    public void FastParentExit_StillCorrelatesChild()
    {
        var tracker = new ProcessTracker();
        var t0 = DateTime.UtcNow;

        var root = tracker.RegisterRootProcess(100, 1, "launcher.exe", @"C:\launcher.exe", "launcher.exe", null, t0);
        tracker.HandleProcessStop(100, 0, t0.AddMilliseconds(5));

        // Child start event arrives 20ms after parent exited
        var child = tracker.HandleProcessStart(202, 100, "worker.exe", @"C:\worker.exe", "worker.exe", 1, t0.AddMilliseconds(25));
        Assert.NotNull(child);
        Assert.Equal(root.InstanceId, child!.ParentInstanceId);
        Assert.Contains("ParentRecentlyExited", child.ParentRelationshipStatus);
    }
}
