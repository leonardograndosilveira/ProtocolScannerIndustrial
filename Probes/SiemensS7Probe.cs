namespace ProtocolScannerIndustrial.Probes;

/// <summary>
/// Siemens S7comm over ISO-on-TCP: COTP connect, S7 Setup Communication, then a read of
/// SZL 0x0011 (module identification) for the CPU order number. Frames match nmap's
/// s7-info.nse. The requested rack/slot is tried first, then common TSAPs, each on a
/// fresh connection because a CPU drops the connection after refusing a TSAP.
/// </summary>
public sealed class SiemensS7Probe(int port = 102) : IProtocolProbe
{
    private const byte ConnectConfirm = 0xD0;
    private const byte S7ProtocolId = 0x32;
    // Module order number (MLFB) starts at this offset of the SZL 0x0011 reply, 20 chars.
    private const int OrderNumberOffset = 43;

    // Destination TSAPs tried after the requested one, high byte 0x01 = PG connection,
    // low byte = rack * 32 + slot:
    //  0x0102 S7-300/400 CPU in slot 2; 0x0101/0x0100 S7-1200/1500 and ET200 CPUs;
    //  0x0103 slot 3, for MPI-to-Ethernet gateways that map the PLC's MPI address into the
    //  slot field (unverified); 0x0200 the OP-connection fallback nmap's s7-info uses.
    private static readonly ushort[] FallbackTsaps = [0x0102, 0x0101, 0x0100, 0x0103, 0x0200];

    private static readonly byte[] SetupCommunication =
        Convert.FromHexString("0300001902f08032010000000000080000f0000001000101e0");

    private static readonly byte[] ReadModuleIdentification =
        Convert.FromHexString("0300002102f080320700000000000800080001120411440100ff09000400110001");

    public ProtocolTarget Target { get; } = new()
    {
        Name = "Siemens S7",
        Port = port,
        Tag = "S7",
        Description = "COTP connect, S7 setup and SZL module read"
    };

    public async Task<ProbeResult> ProbeAsync(IProbeConnection connection, ScanRequest request, CancellationToken cancellationToken)
    {
        var tried = new List<string>();
        foreach (var tsap in CandidateTsaps(request))
        {
            var stream = tried.Count == 0 ? connection.Stream : await connection.ReopenAsync(cancellationToken);
            tried.Add($"{tsap:X4}");
            if (await TryTsapAsync(stream, tsap, cancellationToken) is { } result)
            {
                return result;
            }
        }

        return ProbeResult.Unconfirmed($"No COTP connect confirm for TSAP {string.Join(", ", tried)}");
    }

    /// <summary>PG-connection TSAP for a CPU at rack/slot: high byte 0x01, low byte rack * 32 + slot.</summary>
    public static ushort Tsap(int rack, int slot) => (ushort)(0x0100 | (rack * 0x20 + slot));

    /// <summary>
    /// Tries exactly one TSAP on <paramref name="stream"/>, without fallbacks, so a station
    /// sweep can tell which slot answered. Null when the CPU refuses the COTP connect.
    /// </summary>
    public static async Task<ProbeResult?> TryTsapAsync(Stream stream, ushort tsap, CancellationToken cancellationToken) =>
        await TryConnectCotpAsync(stream, tsap, cancellationToken)
            ? await SetupAndIdentifyAsync(stream, tsap, cancellationToken)
            : null;

    private static IEnumerable<ushort> CandidateTsaps(ScanRequest request) =>
        FallbackTsaps.Prepend(Tsap(Math.Clamp(request.S7Rack, 0, 7), Math.Clamp(request.S7Slot, 0, 31))).Distinct();

    internal static async Task<bool> TryConnectCotpAsync(Stream stream, ushort tsap, CancellationToken cancellationToken)
    {
        try
        {
            var reply = await ExchangeTpktAsync(stream, BuildConnectRequest(tsap), cancellationToken);
            return reply.Length >= 6 && reply[5] == ConnectConfirm;
        }
        catch (IOException)
        {
            return false; // some CPUs hang up instead of sending a disconnect request
        }
    }

    internal static async Task<ProbeResult> SetupAndIdentifyAsync(Stream stream, ushort tsap, CancellationToken cancellationToken)
    {
        var setup = await ExchangeTpktAsync(stream, SetupCommunication, cancellationToken);
        if (ReadPduSize(setup) is not { } pduSize)
        {
            return ProbeResult.Unconfirmed($"COTP OK but no S7comm setup reply: {ProbeIo.Hex(setup)}");
        }

        var detail = $"S7comm setup OK (TSAP {tsap:X4}: rack {(tsap & 0xFF) >> 5}, slot {tsap & 0x1F}; PDU {pduSize})";
        var (szl, failure) = await ProbeIo.TryAfterHandshakeAsync(
            () => ExchangeTpktAsync(stream, ReadModuleIdentification, cancellationToken));
        var orderNumber = szl is null ? null : ReadOrderNumber(szl);
        return orderNumber is null
            ? ProbeResult.Confirmed($"{detail}; SZL 0x0011 not readable ({failure ?? "unexpected reply"})")
            : ProbeResult.Confirmed(detail, [new SignalReading("SZL 0x0011 order no.", orderNumber)]);
    }

    /// <summary>Sends S7 Setup Communication; returns the negotiated PDU size, or null for a non-S7 reply.</summary>
    internal static async Task<int?> SetupAsync(Stream stream, CancellationToken cancellationToken) =>
        ReadPduSize(await ExchangeTpktAsync(stream, SetupCommunication, cancellationToken));

    private static int? ReadPduSize(byte[] setup) =>
        setup.Length >= 27 && setup[7] == S7ProtocolId ? (setup[25] << 8) | setup[26] : null;

    private static byte[] BuildConnectRequest(ushort tsap) =>
        Convert.FromHexString($"0300001611e00000001400c1020100c202{tsap:X4}c0010a");

    private static string? ReadOrderNumber(byte[] reply)
    {
        if (reply.Length <= OrderNumberOffset || reply[7] != S7ProtocolId)
        {
            return null;
        }

        var field = reply.AsSpan(OrderNumberOffset, Math.Min(20, reply.Length - OrderNumberOffset));
        var end = field.IndexOf((byte)0);
        var text = System.Text.Encoding.ASCII.GetString(end < 0 ? field : field[..end]).Trim();
        return text.Length == 0 ? null : text;
    }

    internal static async Task<byte[]> ExchangeTpktAsync(Stream stream, byte[] frame, CancellationToken cancellationToken)
    {
        var header = await ProbeIo.ExchangeAsync(stream, frame, 4, cancellationToken);
        var length = (header[2] << 8) | header[3];
        if (header[0] != 0x03 || length is < 7 or > 4096)
        {
            return header;
        }

        var body = await ProbeIo.ReadExactAsync(stream, length - 4, cancellationToken);
        return [.. header, .. body];
    }
}
