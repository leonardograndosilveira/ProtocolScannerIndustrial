namespace ProtocolScannerIndustrial.Probes;

/// <summary>
/// One FC03 exchange. Exactly one of <see cref="Registers"/>, <see cref="ExceptionCode"/> and
/// <see cref="FramingError"/> is set. <see cref="Unit"/> is the unit id the reply carries.
/// </summary>
public sealed record ModbusFc03Reply(byte Unit, IReadOnlyList<ushort>? Registers, byte? ExceptionCode, string? FramingError);

/// <summary>
/// Sends one Read Holding Registers (FC03) request. A well-formed MBAP reply that echoes
/// our transaction id confirms Modbus/TCP; an exception reply (FC 0x83) still confirms it.
/// </summary>
public sealed class ModbusTcpProbe(int port = 502) : IProtocolProbe
{
    // "SC": any fixed id works for the single request a scan sends per connection.
    private const ushort ScanTransactionId = 0x5343;
    private const byte ReadHoldingRegisters = 0x03;
    // Modbus spec: one FC03 read returns at most 125 registers.
    private const int MaxRegisters = 125;

    public ProtocolTarget Target { get; } = new()
    {
        Name = "Modbus/TCP",
        Port = port,
        Tag = "MODBUS",
        Description = "FC03 read of holding registers"
    };

    public async Task<ProbeResult> ProbeAsync(IProbeConnection connection, ScanRequest request, CancellationToken cancellationToken)
    {
        var count = Math.Clamp(request.SignalCount, 1, MaxRegisters);
        var start = Math.Clamp(request.ModbusStartRegister, 0, ushort.MaxValue - count + 1);
        var unit = request.ModbusUnitId;
        var reply = await ReadHoldingRegistersAsync(connection.Stream, ScanTransactionId, unit, start, count, cancellationToken);
        return reply switch
        {
            { FramingError: { } error } => ProbeResult.Unconfirmed(error),
            { ExceptionCode: { } code } => ProbeResult.Confirmed($"Unit {unit} answered with Modbus exception 0x{code:X2}"),
            _ => ProbeResult.Confirmed(
                $"Unit {unit} answered FC03 with {count} registers",
                reply.Registers!.Select((value, i) => new SignalReading($"HR[{start + i}]", value.ToString())).ToList())
        };
    }

    /// <summary>
    /// Sends FC03 for <paramref name="count"/> registers from 0-based <paramref name="start"/>
    /// and parses the reply. A reply whose transaction id differs is a framing error, so a
    /// late answer to an earlier request is never read as this one's.
    /// </summary>
    public static async Task<ModbusFc03Reply> ReadHoldingRegistersAsync(
        Stream stream, ushort transactionId, byte unit, int start, int count, CancellationToken cancellationToken)
    {
        byte[] frame =
        [
            (byte)(transactionId >> 8), (byte)transactionId, 0x00, 0x00, 0x00, 0x06, unit, ReadHoldingRegisters,
            (byte)(start >> 8), (byte)start, (byte)(count >> 8), (byte)count
        ];

        var header = await ProbeIo.ExchangeAsync(stream, frame, 7, cancellationToken);
        var length = (header[4] << 8) | header[5];
        var isMbap = header[0] == frame[0] && header[1] == frame[1]
                     && header[2] == 0 && header[3] == 0 && length is >= 3 and <= 254; // unit + function + at least 1 byte
        if (!isMbap)
        {
            return new(header[6], null, null, $"Reply is not MBAP: {ProbeIo.Hex(header)}");
        }

        var pdu = await ProbeIo.ReadExactAsync(stream, length - 1, cancellationToken);
        return ParsePdu(header[6], pdu, count);
    }

    private static ModbusFc03Reply ParsePdu(byte unit, byte[] pdu, int count)
    {
        if (pdu[0] == (ReadHoldingRegisters | 0x80))
        {
            return new(unit, null, pdu[1], null);
        }

        var expectedBytes = count * 2;
        if (pdu[0] != ReadHoldingRegisters || pdu[1] != expectedBytes || pdu.Length < 2 + expectedBytes)
        {
            return new(unit, null, null, $"MBAP framing but unexpected PDU: {ProbeIo.Hex(pdu)}");
        }

        var registers = Enumerable.Range(0, count).Select(i => (ushort)((pdu[2 + i * 2] << 8) | pdu[3 + i * 2])).ToList();
        return new(unit, registers, null, null);
    }
}
