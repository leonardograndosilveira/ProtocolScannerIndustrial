using ProtocolScannerIndustrial.Probes;

namespace ProtocolScannerIndustrial;

public sealed class ScanRequest
{
    public string BaseIp { get; set; } = "192.168.1";
    public int StartHost { get; set; } = 1;
    public int EndHost { get; set; } = 32;
    public int ConnectTimeoutMs { get; set; } = 350;
    /// <summary>Budget for the whole protocol exchange once the port is open.</summary>
    public int ProbeTimeoutMs { get; set; } = 1500;
    /// <summary>How many values each probe reads (capped per protocol).</summary>
    public int SignalCount { get; set; } = 4;
    public byte ModbusUnitId { get; set; } = 1;
    /// <summary>0-based PDU address of the first holding register.</summary>
    public int ModbusStartRegister { get; set; }
    /// <summary>1-based %R register, as written in the PLC program.</summary>
    public int SrtpStartRegister { get; set; } = 1;
    public int S7Rack { get; set; }
    public int S7Slot { get; set; } = 2;
}

public sealed class ProtocolTarget
{
    public required string Name { get; init; }
    public required int Port { get; init; }
    public required string Tag { get; init; }
    public required string Description { get; init; }
}

public static class ScanStatus
{
    /// <summary>The peer answered the protocol handshake correctly.</summary>
    public const string Confirmed = "CONFIRMED";
    /// <summary>TCP port accepted the connection but the protocol was not confirmed.</summary>
    public const string Open = "OPEN";
}

public sealed class ScanFinding
{
    public required string Timestamp { get; init; }
    public required string IpAddress { get; init; }
    public required string Protocol { get; init; }
    public required int Port { get; init; }
    public required string Status { get; init; }
    public required string Detail { get; init; }
    public IReadOnlyList<SignalReading> Signals { get; init; } = [];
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
    /// <summary>Findings whose protocol was confirmed.</summary>
    public required int ProtocolHits { get; init; }
    /// <summary>All open ports, confirmed or not.</summary>
    public required int OpenPorts { get; init; }
    public required IReadOnlyList<HostScanResult> HostResults { get; init; }
    public required IReadOnlyList<ScanFinding> FlatFindings { get; init; }
}
