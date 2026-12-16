using System.Buffers.Binary;

namespace ProtocolScannerIndustrial.Tests;

/// <summary>How a fake Modbus gateway answers one unit id. Units it does not list stay silent.</summary>
public sealed record GatewayReply(byte? ExceptionCode = null, int DelayMs = 0);

/// <summary>Device emulations for the station sweep: serial gateways and partial S7 peers.</summary>
public static class FakeGateways
{
    /// <summary>
    /// Modbus/TCP-to-RTU gateway. Holding register n of unit u holds u * 100 + n. Replies
    /// echo the request's transaction id and unit, as the spec requires.
    /// </summary>
    public static Func<Stream, CancellationToken, Task> ModbusGateway(IReadOnlyDictionary<byte, GatewayReply> units) =>
        async (stream, ct) =>
        {
            while (true)
            {
                var header = await ReadAsync(stream, 7, ct);
                var pdu = await ReadAsync(stream, ((header[4] << 8) | header[5]) - 1, ct);
                if (!units.TryGetValue(header[6], out var reply))
                {
                    continue; // nothing on the serial bus at this address
                }

                if (reply.DelayMs > 0)
                {
                    await Task.Delay(reply.DelayMs, ct);
                }

                var body = reply.ExceptionCode is { } code ? [(byte)(pdu[0] | 0x80), code] : Registers(header[6], pdu);
                byte[] mbap = [header[0], header[1], 0, 0, (byte)((body.Length + 1) >> 8), (byte)(body.Length + 1), header[6]];
                await stream.WriteAsync((byte[])[.. mbap, .. body], ct);
            }
        };

    private static byte[] Registers(byte unit, byte[] pdu)
    {
        var start = (pdu[1] << 8) | pdu[2];
        var count = (pdu[3] << 8) | pdu[4];
        var reply = new byte[2 + count * 2];
        reply[0] = 0x03;
        reply[1] = (byte)(count * 2);
        for (var i = 0; i < count; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(2 + i * 2), (ushort)(unit * 100 + start + i));
        }

        return reply;
    }

    /// <summary>Confirms the COTP connect for any TSAP, then answers S7 setup with a bare TPKT.</summary>
    public static async Task S7CotpOnlyAsync(Stream stream, CancellationToken ct)
    {
        await ReadTpktAsync(stream, ct);
        await stream.WriteAsync(Convert.FromHexString("0300001611d00001001400c0010ac1020100c2020102"), ct);
        await ReadTpktAsync(stream, ct);
        await stream.WriteAsync(Convert.FromHexString("0300000702f080"), ct);
        await Task.Delay(Timeout.Infinite, ct);
    }

    /// <summary>Confirms the COTP connect, then never answers (MPI gateway with no PLC there).</summary>
    public static async Task S7AcceptThenSilentAsync(Stream stream, CancellationToken ct)
    {
        await ReadTpktAsync(stream, ct);
        await stream.WriteAsync(Convert.FromHexString("0300001611d00001001400c0010ac1020100c2020102"), ct);
        await Task.Delay(Timeout.Infinite, ct);
    }

    /// <summary>Confirms the COTP connect, then hangs up on the S7 setup.</summary>
    public static async Task S7AcceptThenCloseAsync(Stream stream, CancellationToken ct)
    {
        await ReadTpktAsync(stream, ct);
        await stream.WriteAsync(Convert.FromHexString("0300001611d00001001400c0010ac1020100c2020102"), ct);
        await ReadTpktAsync(stream, ct);
    }

    private static async Task<byte[]> ReadTpktAsync(Stream stream, CancellationToken ct)
    {
        var header = await ReadAsync(stream, 4, ct);
        return [.. header, .. await ReadAsync(stream, ((header[2] << 8) | header[3]) - 4, ct)];
    }

    private static async Task<byte[]> ReadAsync(Stream stream, int length, CancellationToken ct)
    {
        var buffer = new byte[length];
        await stream.ReadExactlyAsync(buffer, ct);
        return buffer;
    }
}
