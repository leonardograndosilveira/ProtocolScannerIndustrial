namespace ProtocolScannerIndustrial.Probes;

/// <summary>
/// Siemens S7comm over ISO-on-TCP: COTP connect, S7 Setup Communication, then a read of
/// SZL 0x0011 (module identification) for the CPU order number. Frames match nmap's
/// s7-info.nse; only the destination TSAP is built from the requested rack/slot.
/// </summary>
public sealed class SiemensS7Probe(int port = 102) : IProtocolProbe
{
    private const byte ConnectConfirm = 0xD0;
    private const byte S7ProtocolId = 0x32;
    // Module order number (MLFB) starts at this offset of the SZL 0x0011 reply, 20 chars.
    private const int OrderNumberOffset = 43;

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

    public async Task<ProbeResult> ProbeAsync(Stream stream, ScanRequest request, CancellationToken cancellationToken)
    {
        var tsapLow = (byte)(request.S7Rack * 0x20 + request.S7Slot);
        var cotp = await ExchangeTpktAsync(stream, BuildConnectRequest(tsapLow), cancellationToken);
        if (cotp.Length < 6 || cotp[5] != ConnectConfirm)
        {
            return ProbeResult.Unconfirmed($"No COTP connect confirm for TSAP 01{tsapLow:X2}: {ProbeIo.Hex(cotp)}");
        }

        var setup = await ExchangeTpktAsync(stream, SetupCommunication, cancellationToken);
        if (setup.Length < 27 || setup[7] != S7ProtocolId)
        {
            return ProbeResult.Unconfirmed($"COTP OK but no S7comm setup reply: {ProbeIo.Hex(setup)}");
        }

        var pduSize = (setup[25] << 8) | setup[26];
        var detail = $"S7comm setup OK (rack {request.S7Rack}, slot {request.S7Slot}, PDU {pduSize})";
        var (szl, failure) = await ProbeIo.TryAfterHandshakeAsync(
            () => ExchangeTpktAsync(stream, ReadModuleIdentification, cancellationToken));
        var orderNumber = szl is null ? null : ReadOrderNumber(szl);
        return orderNumber is null
            ? ProbeResult.Confirmed($"{detail}; SZL 0x0011 not readable ({failure ?? "unexpected reply"})")
            : ProbeResult.Confirmed(detail, [new SignalReading("SZL 0x0011 order no.", orderNumber)]);
    }

    private static byte[] BuildConnectRequest(byte tsapLow) =>
        Convert.FromHexString($"0300001611e00000001400c1020100c20201{tsapLow:X2}c0010a");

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

    private static async Task<byte[]> ExchangeTpktAsync(Stream stream, byte[] frame, CancellationToken cancellationToken)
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
