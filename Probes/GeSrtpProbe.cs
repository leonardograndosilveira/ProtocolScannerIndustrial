namespace ProtocolScannerIndustrial.Probes;

/// <summary>
/// GE SRTP: a 56-byte all-zero init that a PLC answers with type 0x01, then one
/// READ_SYS_MEMORY per %R register. Frame layout copied from the field-proven client in
/// Al.Ge.SRTP/uGESRTP.cs (msg_init, msg_base); byte 31 is not checked because the
/// simulator sends 0xC0 while a real PLC sends 0x94 there.
/// </summary>
public sealed class GeSrtpProbe(int port = 18245) : IProtocolProbe
{
    private const int FrameLength = 56;
    private const byte InitReply = 0x01;
    private const byte ReadOkReply = 0x03;
    private const byte ReadSysMemory = 0x04;
    private const byte RegisterSegment = 0x08;
    // One word per request: uGESRTP.cs only proves 1-2 words inline at offset 44, and
    // larger reads come back split into a status packet plus a data packet.
    private const int MaxWords = 6;

    public ProtocolTarget Target { get; } = new()
    {
        Name = "GE SRTP",
        Port = port,
        Tag = "SRTP",
        Description = "Init handshake and %R register read"
    };

    public async Task<ProbeResult> ProbeAsync(IProbeConnection connection, ScanRequest request, CancellationToken cancellationToken)
    {
        var stream = connection.Stream;
        var init = await ProbeIo.ExchangeAsync(stream, new byte[FrameLength], FrameLength, cancellationToken);
        if (init[0] != InitReply)
        {
            return ProbeResult.Unconfirmed($"Init reply type 0x{init[0]:X2}, expected 0x01");
        }

        var count = Math.Clamp(request.SignalCount, 1, MaxWords);
        var first = Math.Clamp(request.SrtpStartRegister, 1, ushort.MaxValue - count + 1);
        var signals = new List<SignalReading>();
        for (var register = first; register < first + count; register++)
        {
            var (reply, failure) = await ProbeIo.TryAfterHandshakeAsync(
                () => ProbeIo.ExchangeAsync(stream, BuildReadFrame(register), FrameLength, cancellationToken));
            if (reply is null || reply[0] != ReadOkReply)
            {
                var reason = failure ?? $"refused, reply type 0x{reply![0]:X2}";
                return ProbeResult.Confirmed($"Init accepted; %R{register} read failed ({reason})", signals);
            }

            signals.Add(new SignalReading($"%R{register}", BitConverter.ToInt16(reply, 44).ToString()));
        }

        return ProbeResult.Confirmed($"Init accepted; read {count} words from %R{first}", signals);
    }

    private static byte[] BuildReadFrame(int register)
    {
        var frame = new byte[FrameLength];
        frame[0] = 0x02;  // transmit
        frame[9] = 0x01;
        frame[17] = 0x01;
        frame[30] = 0x06; // sequence number (repeated)
        frame[31] = 0xC0; // message type
        frame[36] = 0x10; // mailbox destination 0x0E10
        frame[37] = 0x0E;
        frame[40] = 0x01; // packet number
        frame[41] = 0x01; // total packets
        frame[42] = ReadSysMemory;
        frame[43] = RegisterSegment;
        var address = register - 1; // %R is 1-based on the PLC, 0-based on the wire
        frame[44] = (byte)address;
        frame[45] = (byte)(address >> 8);
        frame[46] = 0x01; // one word
        return frame;
    }
}
