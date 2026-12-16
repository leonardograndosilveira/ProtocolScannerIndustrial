using ProtocolScannerIndustrial.Probes;

namespace ProtocolScannerIndustrial;

/// <summary>Address ranges to read from one S7 CPU. Ranges are inclusive byte addresses.</summary>
public sealed class S7MemoryScanRequest
{
    public string Host { get; set; } = "";
    public ushort Tsap { get; set; }
    public int DbFirst { get; set; }
    public int DbLast { get; set; }
    /// <summary>Bytes read from the start of each DB found; shorter DBs are read whole.</summary>
    public int DbBytes { get; set; }
    public int MerkerFirst { get; set; }
    public int MerkerLast { get; set; }
    public int InputFirst { get; set; }
    public int InputLast { get; set; }
    public int OutputFirst { get; set; }
    public int OutputLast { get; set; }
    public int ConnectTimeoutMs { get; set; } = 1000;
    /// <summary>Per request. MPI gateways run at 187.5 kbit/s, so keep this well above the LAN norm.</summary>
    public int ReplyTimeoutMs { get; set; } = 2000;

    public S7MemoryScanRequest() => ApplyStandard();

    /// <summary>S7-300 defaults: 22 requests against the test fake (3 DBs found); not yet timed through a gateway.</summary>
    public void ApplyStandard() =>
        (DbFirst, DbLast, DbBytes, MerkerFirst, MerkerLast, InputFirst, InputLast, OutputFirst, OutputLast) =
        (1, 100, 64, 0, 255, 0, 127, 0, 127);

    /// <summary>Wider sweep: 65 requests against the same fake, about 3 times the standard scan.</summary>
    public void ApplyWide() =>
        (DbFirst, DbLast, DbBytes, MerkerFirst, MerkerLast, InputFirst, InputLast, OutputFirst, OutputLast) =
        (1, 500, 128, 0, 1023, 0, 127, 0, 127);
}

/// <summary>Bytes read from one area range. <see cref="Note"/> explains a shortened read.</summary>
public sealed record S7MemoryBlock(S7Area Area, int Db, int Start, byte[] Data, string? Note = null);

public sealed record S7MemorySnapshot(
    IReadOnlyList<S7MemoryBlock> Blocks,
    IReadOnlyList<int> DbsFound,
    int DbsAbsent,
    IReadOnlyList<string> Notes,
    int Requests,
    TimeSpan Elapsed,
    int PduSize);

/// <summary>
/// One reported address. The wire carries no data types, so the columns are readings of
/// the same bytes, not declared types; <see cref="Was"/> is set when a re-read changed them.
/// </summary>
public sealed record S7ValueRow(string Address, string Hex, string Integer, string RealOrBits, string? Was = null);
