namespace ProtocolScannerIndustrial;

public enum StationProtocol
{
    /// <summary>Modbus/TCP unit ids, e.g. RTU slaves behind a TCP-to-RS-485 gateway.</summary>
    Modbus,
    /// <summary>S7 rack/slot TSAPs, e.g. MPI addresses behind an MPI-to-Ethernet gateway.</summary>
    S7
}

/// <summary>Sweep of station addresses behind one IP: Modbus unit ids, or S7 slots in one rack.</summary>
public sealed class StationSweepRequest
{
    public string Host { get; set; } = "192.168.1.10";
    public StationProtocol Protocol { get; set; } = StationProtocol.Modbus;
    /// <summary>Modbus unit id (1..247) or S7 slot (0..31).</summary>
    public int FirstStation { get; set; } = 1;
    public int LastStation { get; set; } = 32;
    public int S7Rack { get; set; }
    /// <summary>0-based holding register read at each Modbus unit.</summary>
    public int ModbusRegister { get; set; }
    public int ConnectTimeoutMs { get; set; } = 1000;
    /// <summary>
    /// Per station. A serial gateway waits on its own bus timeout before it answers 0x0B,
    /// so values far below 1000 ms can report a slow station as silent.
    /// </summary>
    public int ReplyTimeoutMs { get; set; } = 1000;
}

public static class StationStatus
{
    /// <summary>A station is there: data, a Modbus exception from the device, or a full S7 setup.</summary>
    public const string Answered = "ANSWERED";
    /// <summary>S7 only: the COTP connect was accepted but the S7 setup failed.</summary>
    public const string Accepted = "ACCEPTED";
    /// <summary>The gateway or CPU said no station is there (Modbus 0x0A/0x0B, S7 TSAP refused).</summary>
    public const string Refused = "REFUSED";
    /// <summary>Nothing came back before the reply timeout.</summary>
    public const string NoReply = "NO_REPLY";
}

/// <summary><see cref="Tsap"/> is set on answered S7 slots, so a memory scan can connect to them.</summary>
public sealed record StationResult(string Station, string Status, string Detail, string? Value = null, ushort? Tsap = null);
