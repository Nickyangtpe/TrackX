using TrackX.Core.Tracking;
using Xunit;

namespace TrackX.Tests;

public class NetworkTrackerTests
{
    [Fact]
    public void TcpAndDnsCorrelation_AssignsHonestConfidence()
    {
        var tracker = new NetworkTracker();
        var t0 = DateTime.UtcNow;
        string procA = "p100_1";
        string procB = "p200_1";

        tracker.RecordDns(procA, 100, "api.example.com", "A", new[] { "93.184.216.34" }, "0", t0);

        // Same process connects -> High confidence
        var connA = tracker.RecordNetworkEvent(procA, 100, "app.exe", "TCP", "Connect", "192.168.1.10", 51000, "93.184.216.34", 443, 0, t0.AddMilliseconds(10));
        tracker.RecordNetworkEvent(procA, 100, "app.exe", "TCP", "Send", "192.168.1.10", 51000, "93.184.216.34", 443, 512, t0.AddMilliseconds(20));
        tracker.RecordNetworkEvent(procA, 100, "app.exe", "TCP", "Disconnect", "192.168.1.10", 51000, "93.184.216.34", 443, 0, t0.AddMilliseconds(110));

        Assert.Equal("api.example.com", connA.ResolvedDomain);
        Assert.Equal("High", connA.DomainConfidence);
        Assert.Equal(512, connA.BytesSent);
        Assert.Equal("Closed", connA.State);
        Assert.True(connA.DurationMs >= 99);

        // Different process connects to same IP -> Estimated (not Confirmed!)
        var connB = tracker.RecordNetworkEvent(procB, 200, "other.exe", "TCP", "Connect", "192.168.1.10", 51001, "93.184.216.34", 443, 0, t0.AddMilliseconds(30));
        Assert.Equal("Estimated", connB.DomainConfidence);

        // Unknown IP -> Unknown confidence
        var connUnknown = tracker.RecordNetworkEvent(procA, 100, "app.exe", "UDP", "Send", "::", 5353, "2001:db8::1", 443, 128, t0.AddMilliseconds(40));
        Assert.Equal("IPv6", connUnknown.AddressFamily);
        Assert.Equal("Unknown", connUnknown.DomainConfidence);
        Assert.Null(connUnknown.ResolvedDomain);
    }
}
