using System.Buffers.Binary;
using System.Collections.Concurrent;

namespace ProtocolScannerIndustrial.Tests;

/// <summary>
/// S7 CPU with real memory for the memory-scan tests. It enforces what a CPU enforces: the
/// negotiated PDU for both job and reply, DB and area lengths (0x05 past the end, 0x0A for a
/// missing DB, 0x03 for a protected one), and fill bytes between odd-length reply items.
/// Anything but setup and Read Var is recorded as a violation, so the tests also prove the
/// scan stays read-only. Frame layout per Wireshark's packet-s7comm.c.
/// </summary>
public sealed class FakeS7Plc
{
    private int _requests;

    public Dictionary<int, byte[]> Dbs { get; } = [];
    public HashSet<int> ProtectedDbs { get; } = [];
    public byte[] Merkers { get; } = new byte[256];
    public byte[] Inputs { get; } = new byte[128];
    public byte[] Outputs { get; } = new byte[128];
    public int PduSize { get; init; } = 240;
    public ushort? AcceptedTsap { get; init; }
    /// <summary>The Read Var request with this 1-based number gets no reply (a lost frame).</summary>
    public int? SilentRequest { get; init; }
    /// <summary>From this 1-based Read Var request on, nothing is answered (the CPU went away).</summary>
    public int? SilentFrom { get; init; }
    public Action<int>? OnRequest { get; set; }

    public int Requests => _requests;
    public int MaxJobLength { get; private set; }
    public int MaxReplyLength { get; private set; }
    public ConcurrentQueue<string> Violations { get; } = new();

    public async Task ServeAsync(Stream stream, CancellationToken ct)
    {
        var connect = await ReadTpktAsync(stream, ct);
        if (AcceptedTsap is { } accepted && BinaryPrimitives.ReadUInt16BigEndian(connect.AsSpan(17)) != accepted)
        {
            await stream.WriteAsync(Convert.FromHexString("0300000b06800000000100"), ct); // COTP disconnect
            return;
        }

        await stream.WriteAsync(Convert.FromHexString("0300001611d00001001400c0010ac1020100c2020102"), ct);
        while (true)
        {
            var frame = await ReadTpktAsync(stream, ct);
            if (frame[8] == 0x01 && frame[17] == 0xF0)
            {
                await stream.WriteAsync(Convert.FromHexString($"0300001b02f080320300000000000800000000f00000010001{PduSize:X4}"), ct);
            }
            else if (frame[8] == 0x01 && frame[17] == 0x04)
            {
                var number = Interlocked.Increment(ref _requests);
                OnRequest?.Invoke(number);
                if (number != SilentRequest && !(number >= SilentFrom))
                {
                    await stream.WriteAsync(ReadVar(frame), ct);
                }
            }
            else
            {
                Violations.Enqueue($"Unexpected S7 frame {Convert.ToHexString(frame)}");
                return;
            }
        }
    }

    private byte[] ReadVar(byte[] job)
    {
        MaxJobLength = Math.Max(MaxJobLength, job.Length - 7);
        if (job.Length - 7 > PduSize)
        {
            return Violation($"Job of {job.Length - 7} bytes exceeds PDU {PduSize}", job);
        }

        var count = job[18];
        var data = new List<byte>();
        for (var i = 0; i < count; i++)
        {
            var item = job.AsSpan(19 + i * 12, 12);
            var (code, bytes) = Lookup((byte)item[8], BinaryPrimitives.ReadUInt16BigEndian(item[6..]),
                ((item[9] << 16) | (item[10] << 8) | item[11]) >> 3, BinaryPrimitives.ReadUInt16BigEndian(item[4..]));
            data.AddRange(code == 0xFF ? [0xFF, 0x04, (byte)(bytes.Length * 8 >> 8), (byte)(bytes.Length * 8)] : [code, 0x00, 0x00, 0x00]);
            data.AddRange(bytes);
            if (bytes.Length % 2 == 1 && i < count - 1)
            {
                data.Add(0x00); // fill byte
            }
        }

        var replyLength = 12 + 2 + data.Count;
        MaxReplyLength = Math.Max(MaxReplyLength, replyLength);
        if (replyLength > PduSize)
        {
            return Violation($"Reply of {replyLength} bytes exceeds PDU {PduSize}", job);
        }

        byte[] head = [0x32, 0x03, 0x00, 0x00, job[11], job[12], 0x00, 0x02, (byte)(data.Count >> 8), (byte)data.Count, 0x00, 0x00, 0x04, count];
        return Tpkt([.. head, .. data]);
    }

    private (byte Code, byte[] Bytes) Lookup(byte area, int db, int start, int length)
    {
        byte[]? memory = area switch
        {
            0x81 => Inputs,
            0x82 => Outputs,
            0x83 => Merkers,
            0x84 => Dbs.GetValueOrDefault(db),
            _ => null
        };
        if (area == 0x84 && ProtectedDbs.Contains(db))
        {
            return (0x03, []);
        }

        if (memory is null)
        {
            return (0x0A, []);
        }

        return start + length > memory.Length ? ((byte)0x05, []) : ((byte)0xFF, memory[start..(start + length)]);
    }

    private byte[] Violation(string reason, byte[] job)
    {
        Violations.Enqueue(reason);
        // Header error class 0x85 with no parameters, as a CPU answers a malformed job.
        return Tpkt([0x32, 0x03, 0x00, 0x00, job[11], job[12], 0x00, 0x00, 0x00, 0x00, 0x85, 0x00]);
    }

    private static byte[] Tpkt(byte[] s7)
    {
        var length = s7.Length + 7;
        return [0x03, 0x00, (byte)(length >> 8), (byte)length, 0x02, 0xF0, 0x80, .. s7];
    }

    private static async Task<byte[]> ReadTpktAsync(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, ct);
        var body = new byte[((header[2] << 8) | header[3]) - 4];
        await stream.ReadExactlyAsync(body, ct);
        return [.. header, .. body];
    }
}
