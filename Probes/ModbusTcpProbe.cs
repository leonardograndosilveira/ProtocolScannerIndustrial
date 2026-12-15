namespace ProtocolScannerIndustrial.Probes;

/// <summary>
/// Sends one Read Holding Registers (FC03) request. A well-formed MBAP reply that echoes
/// our transaction id confirms Modbus/TCP; an exception reply (FC 0x83) still confirms it.
/// </summary>
public sealed class ModbusTcpProbe(int port = 502) : IProtocolProbe
{
    private const byte TransactionHigh = 0x53;
    private const byte TransactionLow = 0x43;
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
        var stream = connection.Stream;
        var count = Math.Clamp(request.SignalCount, 1, MaxRegisters);
        var start = Math.Clamp(request.ModbusStartRegister, 0, ushort.MaxValue - count + 1);
        byte[] frame =
        [
            TransactionHigh, TransactionLow, 0x00, 0x00, 0x00, 0x06, request.ModbusUnitId, ReadHoldingRegisters,
            (byte)(start >> 8), (byte)start, (byte)(count >> 8), (byte)count
        ];

        var header = await ProbeIo.ExchangeAsync(stream, frame, 7, cancellationToken);
        var length = (header[4] << 8) | header[5];
        var isMbap = header[0] == TransactionHigh && header[1] == TransactionLow
                     && header[2] == 0 && header[3] == 0 && length is >= 3 and <= 254; // unit + function + at least 1 byte
        if (!isMbap)
        {
            return ProbeResult.Unconfirmed($"Reply is not MBAP: {ProbeIo.Hex(header)}");
        }

        var pdu = await ProbeIo.ReadExactAsync(stream, length - 1, cancellationToken);
        return ParsePdu(pdu, request.ModbusUnitId, start, count);
    }

    private static ProbeResult ParsePdu(byte[] pdu, byte unit, int start, int count)
    {
        if (pdu[0] == (ReadHoldingRegisters | 0x80))
        {
            return ProbeResult.Confirmed($"Unit {unit} answered with Modbus exception 0x{pdu[1]:X2}");
        }

        var expectedBytes = count * 2;
        if (pdu[0] != ReadHoldingRegisters || pdu[1] != expectedBytes || pdu.Length < 2 + expectedBytes)
        {
            return ProbeResult.Unconfirmed($"MBAP framing but unexpected PDU: {ProbeIo.Hex(pdu)}");
        }

        var signals = Enumerable.Range(0, count)
            .Select(i => new SignalReading($"HR[{start + i}]", ((pdu[2 + i * 2] << 8) | pdu[3 + i * 2]).ToString()))
            .ToList();
        return ProbeResult.Confirmed($"Unit {unit} answered FC03 with {count} registers", signals);
    }
}
