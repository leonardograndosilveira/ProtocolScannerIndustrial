using System.Buffers.Binary;
using System.Text;

namespace ProtocolScannerIndustrial.Tests;

/// <summary>
/// Minimal device emulations. The Modbus, S7 and EtherNet/IP fakes are cross-checked
/// against nmap's modbus-discover, s7-info and enip-info scripts (see LEDGER.md), so the
/// probe tests are not only checked against the probe author's own reading of the spec.
/// </summary>
public static class FakeDevices
{
    public const string S7OrderNumber = "6ES7 315-2EH14-0AB0";
    public const string EnipProductName = "1756-L71/B LOGIX5571";

    /// <summary>Holding register n holds n * 10. FC17 (report slave id) answers for nmap.</summary>
    public static async Task ModbusAsync(Stream stream, CancellationToken ct)
    {
        while (true)
        {
            var header = await ReadAsync(stream, 7, ct);
            var pdu = await ReadAsync(stream, ((header[4] << 8) | header[5]) - 1, ct);
            byte[] reply = pdu[0] switch
            {
                0x03 => ReadHoldingRegisters(pdu),
                0x11 => [0x11, 0x06, 0x46, 0x41, 0x4B, 0x45, 0x00, 0xFF], // "FAKE", run status on
                _ => [(byte)(pdu[0] | 0x80), 0x01]
            };
            byte[] mbap = [header[0], header[1], 0, 0, (byte)((reply.Length + 1) >> 8), (byte)(reply.Length + 1), header[6]];
            await stream.WriteAsync((byte[])[.. mbap, .. reply], ct);
        }
    }

    private static byte[] ReadHoldingRegisters(byte[] pdu)
    {
        var start = (pdu[1] << 8) | pdu[2];
        var count = (pdu[3] << 8) | pdu[4];
        var reply = new byte[2 + count * 2];
        reply[0] = 0x03;
        reply[1] = (byte)(count * 2);
        for (var i = 0; i < count; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(2 + i * 2), (ushort)((start + i) * 10));
        }

        return reply;
    }

    /// <summary>Answers every request with a Modbus exception 0x02 (illegal data address).</summary>
    public static async Task ModbusExceptionAsync(Stream stream, CancellationToken ct)
    {
        var header = await ReadAsync(stream, 7, ct);
        var pdu = await ReadAsync(stream, ((header[4] << 8) | header[5]) - 1, ct);
        await stream.WriteAsync(new byte[] { header[0], header[1], 0, 0, 0, 3, header[6], (byte)(pdu[0] | 0x80), 0x02 }, ct);
    }

    /// <summary>Mirrors SimuladorSRTP: init reply 0x01, read reply 0x03 with LE words at 44; %R n = n + 1000.</summary>
    public static async Task SrtpAsync(Stream stream, CancellationToken ct)
    {
        var init = await ReadAsync(stream, 56, ct);
        var initReply = new byte[56];
        initReply[0] = init[0] == 0x00 ? (byte)0x01 : (byte)0x04;
        await stream.WriteAsync(initReply, ct);
        while (true)
        {
            var request = await ReadAsync(stream, 56, ct);
            var reply = new byte[56];
            reply[0] = request[0] == 0x02 && request[42] == 0x04 && request[43] == 0x08 ? (byte)0x03 : (byte)0x04;
            var address = request[44] | (request[45] << 8);
            for (var i = 0; reply[0] == 0x03 && i < Math.Min((int)request[46], 6); i++)
            {
                BinaryPrimitives.WriteInt16LittleEndian(reply.AsSpan(44 + i * 2), (short)(address + 1 + i + 1000));
            }

            await stream.WriteAsync(reply, ct);
        }
    }

    public static Task S7Async(Stream stream, CancellationToken ct) => S7Cpu()(stream, ct);

    /// <summary>
    /// S7 CPU that accepts only <paramref name="acceptedTsap"/> (any when null). A wrong TSAP
    /// gets a COTP disconnect request, or a plain hang-up when <paramref name="hangUpOnRefuse"/>.
    /// </summary>
    public static Func<Stream, CancellationToken, Task> S7Cpu(ushort? acceptedTsap = null, bool hangUpOnRefuse = false) =>
        async (stream, ct) =>
        {
            var request = await ReadTpktAsync(stream, ct);
            var tsap = BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(17)); // CR: c2 02 <dst TSAP> at 15..18
            if (acceptedTsap is not null && tsap != acceptedTsap)
            {
                if (!hangUpOnRefuse)
                {
                    await stream.WriteAsync(Convert.FromHexString("0300000b06800000000100"), ct);
                }

                return;
            }

            await stream.WriteAsync(Convert.FromHexString("0300001611d00001001400c0010ac1020100c2020102"), ct);
            await ServeS7Async(stream, ct);
        };

    private static async Task ServeS7Async(Stream stream, CancellationToken ct)
    {
        while (true)
        {
            var frame = await ReadTpktAsync(stream, ct);
            var reply = frame[5] switch
            {
                0xF0 when frame[8] == 0x01 => Convert.FromHexString("0300001b02f080320300000000000800000000f0000001000100f0"),
                0xF0 when frame[8] == 0x07 => SzlReply(frame),
                _ => throw new IOException($"Unexpected S7 frame {Convert.ToHexString(frame)}")
            };
            await stream.WriteAsync(reply, ct);
        }
    }

    /// <summary>
    /// SZL reply shaped like a real CPU's: 4 records of 28 bytes for 0x0011 (module
    /// identification) and 5 of 34 for 0x001C (component identification). nmap's s7-info
    /// waits for at least 125 and 180 bytes, so a single-record reply is not realistic.
    /// </summary>
    private static byte[] SzlReply(byte[] request)
    {
        // Request: params 17..24, data header 25..28, SZL-ID 29..30, index 31..32.
        var szlId = BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(29));
        var (recordLength, records) = szlId == 0x001C ? (34, 5) : (28, 4);
        // Offsets: S7 header 7..16, params 17..28, data header 29..40, first record 41 (index), 43 (text).
        var head = Convert.FromHexString("03000000" + "02f080" + "320700000000" + "000c" + "0000"
            + "000112081284010000000000" + "ff09" + "0000");
        var data = new List<byte>(head);
        data.AddRange([(byte)(szlId >> 8), (byte)szlId, 0x00, 0x01, 0x00, (byte)recordLength, 0x00, (byte)records]);
        for (var index = 1; index <= records; index++)
        {
            var record = new byte[recordLength];
            record[1] = (byte)index;
            var text = szlId == 0x001C ? $"FAKE S7 COMPONENT {index}" : S7OrderNumber;
            Encoding.ASCII.GetBytes(text).CopyTo(record, 2);
            data.AddRange(record);
        }

        var frame = data.ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(2), (ushort)frame.Length);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(15), (ushort)(frame.Length - 29));
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(31), (ushort)(frame.Length - 33));
        return frame;
    }

    public static async Task EtherNetIpAsync(Stream stream, CancellationToken ct)
    {
        var header = await ReadAsync(stream, 24, ct);
        await ReadAsync(stream, BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(2)), ct);
        var name = Encoding.ASCII.GetBytes(EnipProductName);
        var item = new List<byte>();
        item.AddRange([0x01, 0x00]);                                   // encapsulation version
        item.AddRange([0x00, 0x02, 0xAF, 0x12, 0x7F, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]); // sockaddr
        item.AddRange([0x01, 0x00, 0x0E, 0x00, 0x36, 0x00, 0x14, 0x0B]); // vendor 1, type 14, code 54, rev 20.11
        item.AddRange([0x60, 0x30, 0x78, 0x56, 0x34, 0x12, (byte)name.Length]); // status, serial 0x12345678
        item.AddRange(name);
        item.Add(0x03);                                                // state
        var body = new List<byte> { 0x01, 0x00, 0x0C, 0x00, (byte)item.Count, (byte)(item.Count >> 8) };
        body.AddRange(item);
        var reply = new byte[24 + body.Count];
        header.CopyTo(reply, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(reply.AsSpan(2), (ushort)body.Count);
        body.CopyTo(reply, 24);
        await stream.WriteAsync(reply, ct);
    }

    /// <summary>MBAP header claiming length 2: unit + function code, no data byte.</summary>
    public static async Task ModbusTruncatedAsync(Stream stream, CancellationToken ct)
    {
        var header = await ReadAsync(stream, 12, ct);
        await stream.WriteAsync(new byte[] { header[0], header[1], 0, 0, 0, 2, header[6], 0x03 }, ct);
    }

    /// <summary>Accepts the SRTP init, then never answers a read.</summary>
    public static async Task SrtpInitOnlyAsync(Stream stream, CancellationToken ct)
    {
        await ReadAsync(stream, 56, ct);
        var reply = new byte[56];
        reply[0] = 0x01;
        await stream.WriteAsync(reply, ct);
        await Task.Delay(Timeout.Infinite, ct);
    }

    /// <summary>Completes COTP and S7 setup, then hangs up on the SZL read (protected CPU).</summary>
    public static async Task S7WithoutSzlAsync(Stream stream, CancellationToken ct)
    {
        await ReadTpktAsync(stream, ct);
        await stream.WriteAsync(Convert.FromHexString("0300001611d00001001400c0010ac1020100c2020102"), ct);
        await ReadTpktAsync(stream, ct);
        await stream.WriteAsync(Convert.FromHexString("0300001b02f080320300000000000800000000f0000001000100f0"), ct);
        await ReadTpktAsync(stream, ct);
    }

    /// <summary>Some other service on the port: answers with HTTP and hangs up.</summary>
    public static async Task GarbageAsync(Stream stream, CancellationToken ct)
    {
        await stream.WriteAsync("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), ct);
    }

    /// <summary>Accepts and never answers.</summary>
    public static Task SilentAsync(Stream stream, CancellationToken ct) => Task.Delay(Timeout.Infinite, ct);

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
