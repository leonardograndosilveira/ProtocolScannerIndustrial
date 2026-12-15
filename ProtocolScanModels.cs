namespace ProtocolScannerIndustrial;

public sealed class ScanRequest
{
    public string BaseIp { get; set; } = "192.168.1";
    public int StartHost { get; set; } = 1;
    public int EndHost { get; set; } = 32;
    public int ConnectTimeoutMs { get; set; } = 350;
}

public sealed class ProtocolTarget
{
    public required string Name { get; init; }
    public required int Port { get; init; }
    public required string Tag { get; init; }
    public required string Description { get; init; }
}

public sealed class ScanFinding
{
    public required string Timestamp { get; init; }
    public required string IpAddress { get; init; }
    public required string Protocol { get; init; }
    public required int Port { get; init; }
    public required string Status { get; init; }
    public required string Detail { get; init; }
}

public sealed class HostScanResult
{
    public required string IpAddress { get; init; }
    public bool IsReachable { get; init; }
    public List<ScanFinding> Findings { get; init; } = new();
}

public sealed class ScanSummary
{
    public required DateTime StartedAtUtc { get; init; }
    public required DateTime FinishedAtUtc { get; init; }
    public required int HostsScanned { get; init; }
    public required int HostsReachable { get; init; }
    public required int ProtocolHits { get; init; }
    public required IReadOnlyList<HostScanResult> HostResults { get; init; }
    public required IReadOnlyList<ScanFinding> FlatFindings { get; init; }
}
