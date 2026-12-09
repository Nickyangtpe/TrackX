using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using TrackX.Core.Models;

namespace TrackX.Core.Tracking;

public sealed class NetworkTracker
{
    private readonly ConcurrentDictionary<string, NetworkActivityRecord> _connections = new();
    private readonly ConcurrentDictionary<string, DnsActivityRecord> _dnsRecords = new();
    private readonly ConcurrentDictionary<string, List<DnsCacheEntry>> _ipToDnsByProc = new();
    private readonly ConcurrentDictionary<string, List<DnsCacheEntry>> _ipToDnsGlobal = new();
    private long _connSeq;
    private long _dnsSeq;

    private sealed record DnsCacheEntry(string Domain, string ProcessInstanceId, DateTime TimestampUtc);

    public DnsActivityRecord RecordDns(
        string processInstanceId,
        int pid,
        string queryName,
        string? queryType,
        IReadOnlyList<string> resolvedIps,
        string? status,
        DateTime timestampUtc)
    {
        string cleanDomain = queryName.Trim().TrimEnd('.');
        string key = $"{processInstanceId}|{cleanDomain.ToLowerInvariant()}|{queryType ?? ""}|{timestampUtc.Ticks / TimeSpan.TicksPerSecond}";

        var record = _dnsRecords.GetOrAdd(key, _ => new DnsActivityRecord
        {
            DnsId = $"dns_{Interlocked.Increment(ref _dnsSeq)}",
            ProcessInstanceId = processInstanceId,
            ProcessId = pid,
            QueryName = cleanDomain,
            QueryType = queryType,
            Status = status,
            TimestampUtc = timestampUtc
        });

        lock (record)
        {
            foreach (var ip in resolvedIps)
            {
                if (!record.ResolvedIps.Contains(ip))
                    record.ResolvedIps.Add(ip);
            }
            if (!string.IsNullOrEmpty(status))
                record.Status = status;
        }

        foreach (var ip in resolvedIps)
        {
            var entry = new DnsCacheEntry(cleanDomain, processInstanceId, timestampUtc);

            var procList = _ipToDnsByProc.GetOrAdd($"{processInstanceId}|{ip}", _ => new List<DnsCacheEntry>());
            lock (procList)
            {
                procList.RemoveAll(e => string.Equals(e.Domain, cleanDomain, StringComparison.OrdinalIgnoreCase));
                procList.Insert(0, entry);
                if (procList.Count > 16) procList.RemoveRange(16, procList.Count - 16);
            }

            var globalList = _ipToDnsGlobal.GetOrAdd(ip, _ => new List<DnsCacheEntry>());
            lock (globalList)
            {
                globalList.RemoveAll(e => string.Equals(e.Domain, cleanDomain, StringComparison.OrdinalIgnoreCase));
                globalList.Insert(0, entry);
                if (globalList.Count > 32) globalList.RemoveRange(32, globalList.Count - 32);
            }
        }

        return record;
    }

    public (string? Domain, string Confidence, string Note) ResolveDomainForIp(
        string processInstanceId,
        string remoteIp,
        DateTime connectionTimeUtc)
    {
        if (string.IsNullOrWhiteSpace(remoteIp))
            return (null, "Unknown", "Empty IP");

        if (IPAddress.TryParse(remoteIp, out var addr) && IPAddress.IsLoopback(addr))
            return (null, "Confirmed", "Loopback address");

        // 1. Check process-local DNS cache
        if (_ipToDnsByProc.TryGetValue($"{processInstanceId}|{remoteIp}", out var procEntries))
        {
            lock (procEntries)
            {
                var recent = procEntries
                    .Where(e => e.TimestampUtc <= connectionTimeUtc.AddSeconds(2) &&
                                (connectionTimeUtc - e.TimestampUtc).TotalMinutes <= 10)
                    .OrderByDescending(e => e.TimestampUtc)
                    .ToList();

                if (recent.Count == 1)
                    return (recent[0].Domain, "High", "Process-local DNS resolution");

                if (recent.Count > 1)
                    return (recent[0].Domain, "Estimated", $"Ambiguous: {recent.Count} domains resolved to {remoteIp} by this process");
            }
        }

        // 2. Check global DNS cache (lower confidence)
        if (_ipToDnsGlobal.TryGetValue(remoteIp, out var globalEntries))
        {
            lock (globalEntries)
            {
                var recent = globalEntries
                    .Where(e => e.TimestampUtc <= connectionTimeUtc.AddSeconds(2) &&
                                (connectionTimeUtc - e.TimestampUtc).TotalMinutes <= 5)
                    .OrderByDescending(e => e.TimestampUtc)
                    .ToList();

                if (recent.Count >= 1)
                    return (recent[0].Domain, "Estimated", "System-wide DNS cache match (different process)");
            }
        }

        return (null, "Unknown", "No DNS query observed (cached/hardcoded/DoH/proxy)");
    }

    public NetworkActivityRecord RecordNetworkEvent(
        string processInstanceId,
        int pid,
        string processName,
        string protocol,
        string operation,
        string localIp,
        int localPort,
        string remoteIp,
        int remotePort,
        long bytesTransferred,
        DateTime timestampUtc,
        string? direction = null)
    {
        string addrFamily = IPAddress.TryParse(remoteIp, out var ipObj) && ipObj.AddressFamily == AddressFamily.InterNetworkV6
            ? "IPv6"
            : "IPv4";

        string key = $"{processInstanceId}|{protocol}|{localIp}:{localPort}->{remoteIp}:{remotePort}";

        var record = _connections.GetOrAdd(key, _ =>
        {
            var (domain, confidence, note) = ResolveDomainForIp(processInstanceId, remoteIp, timestampUtc);
            return new NetworkActivityRecord
            {
                ConnectionId = $"net_{Interlocked.Increment(ref _connSeq)}",
                ProcessInstanceId = processInstanceId,
                ProcessId = pid,
                ProcessName = processName,
                Protocol = protocol,
                AddressFamily = addrFamily,
                LocalIp = localIp,
                LocalPort = localPort,
                RemoteIp = remoteIp,
                RemotePort = remotePort,
                Direction = direction ?? (operation == "Accept" ? "Inbound" : "Outbound"),
                ResolvedDomain = domain,
                DomainConfidence = confidence,
                CorrelationNote = note,
                State = operation,
                FirstSeenUtc = timestampUtc,
                LastSeenUtc = timestampUtc
            };
        });

        lock (record)
        {
            if (timestampUtc < record.FirstSeenUtc) record.FirstSeenUtc = timestampUtc;
            if (timestampUtc > record.LastSeenUtc) record.LastSeenUtc = timestampUtc;

            switch (operation)
            {
                case "Connect":
                    record.State = "Connected";
                    break;
                case "Disconnect":
                    record.State = "Closed";
                    record.DurationMs = Math.Max(0, (timestampUtc - record.FirstSeenUtc).TotalMilliseconds);
                    break;
                case "Send":
                    if (bytesTransferred > 0) record.BytesSent += bytesTransferred;
                    if (record.State == "Observed") record.State = "Active";
                    break;
                case "Receive":
                    if (bytesTransferred > 0) record.BytesReceived += bytesTransferred;
                    if (record.State == "Observed") record.State = "Active";
                    break;
                case "Retransmit":
                    record.RetransmitCount++;
                    break;
            }

            if (record.ResolvedDomain == null)
            {
                var (domain, confidence, note) = ResolveDomainForIp(processInstanceId, remoteIp, timestampUtc);
                if (domain != null)
                {
                    record.ResolvedDomain = domain;
                    record.DomainConfidence = confidence;
                    record.CorrelationNote = note;
                }
            }
        }

        return record;
    }

    public IReadOnlyList<NetworkActivityRecord> GetAllConnections() =>
        _connections.Values.OrderBy(c => c.FirstSeenUtc).ToList();

    public IReadOnlyList<DnsActivityRecord> GetAllDnsQueries() =>
        _dnsRecords.Values.OrderBy(d => d.TimestampUtc).ToList();
}
