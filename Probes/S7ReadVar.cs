namespace ProtocolScannerIndustrial.Probes;

/// <summary>S7 memory area codes, as Wireshark's s7comm dissector names them.</summary>
public enum S7Area : byte
{
    Inputs = 0x81,
    Outputs = 0x82,
    Merkers = 0x83,
    DataBlock = 0x84
}

/// <summary>One byte range to read; <see cref="Db"/> is 0 outside data blocks.</summary>
public sealed record S7ReadItem(S7Area Area, int Db, int Start, int Length);

/// <summary>One item of a Read Var reply: its return code and, on success, the bytes.</summary>
public sealed record S7ItemResult(byte ReturnCode, byte[] Data)
{
    public bool IsOk => ReturnCode == S7ReadVar.Ok;
}

/// <summary>
/// S7comm Read Var (function 0x04) frames. Layout and codes follow Wireshark's
/// packet-s7comm.c/.h: job header 10 bytes, ack-data header 12, S7ANY item spec 12 bytes
/// (12 0A 10, transport size, length, DB, area, address = byte * 8 + bit). Reply items carry
/// a 4-byte head and, except the last, a fill byte after odd-length data. Read-only: this
/// file builds no other function.
/// </summary>
public static class S7ReadVar
{
    public const byte Ok = 0xFF;
    public const byte ObjectDoesNotExist = 0x0A;
    public const byte InvalidAddress = 0x05;
    public const byte AccessNotAllowed = 0x03;

    private const byte ReadVarFunction = 0x04;
    private const byte TransportSizeByte = 0x02;
    private const int TpktCotpLength = 7;
    private const int JobHeaderLength = 10;
    private const int AckHeaderLength = 12;
    private const int ParamHeadLength = 2;
    private const int ItemSpecLength = 12;
    private const int ReplyItemHeadLength = 4;

    /// <summary>Largest single item whose reply still fits the negotiated PDU.</summary>
    public static int MaxItemBytes(int pduSize) => pduSize - AckHeaderLength - ParamHeadLength - ReplyItemHeadLength;

    public static string Describe(byte code) => code switch
    {
        Ok => "success",
        ObjectDoesNotExist => "object does not exist",
        InvalidAddress => "invalid address",
        AccessNotAllowed => "accessing the object not allowed",
        0x01 => "hardware error",
        0x06 => "data type not supported",
        0x07 => "data type inconsistent",
        _ => $"return code 0x{code:X2}"
    };

    /// <summary>
    /// Groups items in order into requests whose job and worst-case reply both fit
    /// <paramref name="pduSize"/>. Throws when one item alone cannot fit.
    /// </summary>
    public static List<List<S7ReadItem>> Pack(IEnumerable<S7ReadItem> items, int pduSize)
    {
        var requests = new List<List<S7ReadItem>>();
        var current = new List<S7ReadItem>();
        foreach (var item in items)
        {
            if (!Fits([item], pduSize))
            {
                throw new ArgumentException(
                    $"Item {item} needs {item.Length} bytes, expected at most {MaxItemBytes(pduSize)} for PDU {pduSize}");
            }

            if (current.Count > 0 && !Fits([.. current, item], pduSize))
            {
                requests.Add(current);
                current = [];
            }

            current.Add(item);
        }

        if (current.Count > 0)
        {
            requests.Add(current);
        }

        return requests;
    }

    public static bool Fits(IReadOnlyList<S7ReadItem> items, int pduSize)
    {
        var job = JobHeaderLength + ParamHeadLength + ItemSpecLength * items.Count;
        var reply = AckHeaderLength + ParamHeadLength + items.Select((item, i) =>
            ReplyItemHeadLength + item.Length + (item.Length % 2 == 1 && i < items.Count - 1 ? 1 : 0)).Sum();
        return job <= pduSize && reply <= pduSize;
    }

    public static byte[] BuildRequest(IReadOnlyList<S7ReadItem> items, ushort pduRef)
    {
        var paramLength = ParamHeadLength + ItemSpecLength * items.Count;
        var total = TpktCotpLength + JobHeaderLength + paramLength;
        var frame = new List<byte>(total)
        {
            0x03, 0x00, (byte)(total >> 8), (byte)total, // TPKT
            0x02, 0xF0, 0x80,                            // COTP DT, last data unit
            0x32, 0x01, 0x00, 0x00, (byte)(pduRef >> 8), (byte)pduRef,
            (byte)(paramLength >> 8), (byte)paramLength, 0x00, 0x00,
            ReadVarFunction, (byte)items.Count
        };
        foreach (var item in items)
        {
            var bitAddress = item.Start * 8;
            frame.AddRange([
                0x12, 0x0A, 0x10, TransportSizeByte, (byte)(item.Length >> 8), (byte)item.Length,
                (byte)(item.Db >> 8), (byte)item.Db, (byte)item.Area,
                (byte)(bitAddress >> 16), (byte)(bitAddress >> 8), (byte)bitAddress
            ]);
        }

        return [.. frame];
    }

    /// <summary>
    /// Parses a Read Var reply. Throws <see cref="InvalidDataException"/> with the reason when
    /// the frame is not the ack for <paramref name="pduRef"/> or carries a header error.
    /// </summary>
    public static IReadOnlyList<S7ItemResult> ParseResponse(byte[] frame, ushort pduRef, int itemCount)
    {
        const int paramStart = TpktCotpLength + AckHeaderLength;
        if (frame.Length < paramStart || frame[7] != 0x32 || frame[8] != 0x03)
        {
            throw new InvalidDataException($"Not an S7 ack-data reply: {ProbeIo.Hex(frame)}");
        }

        var reference = (ushort)((frame[11] << 8) | frame[12]);
        if (reference != pduRef)
        {
            throw new InvalidDataException($"Reply is for PDU reference {reference}, expected {pduRef}");
        }

        if (frame[17] != 0 || frame[18] != 0)
        {
            throw new InvalidDataException($"S7 header error class 0x{frame[17]:X2} code 0x{frame[18]:X2}");
        }

        if (frame.Length < paramStart + ParamHeadLength
            || frame[paramStart] != ReadVarFunction || frame[paramStart + 1] != itemCount)
        {
            throw new InvalidDataException(
                $"Reply parameters {ProbeIo.Hex(frame.AsSpan(paramStart))} do not match Read Var with {itemCount} items");
        }

        return ParseItems(frame, paramStart + ParamHeadLength, itemCount);
    }

    private static List<S7ItemResult> ParseItems(byte[] frame, int offset, int itemCount)
    {
        var results = new List<S7ItemResult>(itemCount);
        for (var i = 0; i < itemCount; i++)
        {
            if (offset + ReplyItemHeadLength > frame.Length)
            {
                throw new InvalidDataException($"Reply ends inside item {i + 1} of {itemCount}");
            }

            var (code, transportSize) = (frame[offset], frame[offset + 1]);
            var length = (frame[offset + 2] << 8) | frame[offset + 3];
            // Transport sizes 3, 4 and 5 give the length in bits.
            var byteLength = transportSize is 3 or 4 or 5 ? (length + 7) / 8 : length;
            offset += ReplyItemHeadLength;
            if (code != Ok)
            {
                results.Add(new S7ItemResult(code, []));
                continue;
            }

            if (offset + byteLength > frame.Length)
            {
                throw new InvalidDataException($"Item {i + 1} claims {byteLength} bytes past the end of the reply");
            }

            results.Add(new S7ItemResult(code, frame[offset..(offset + byteLength)]));
            offset += byteLength + (byteLength % 2 == 1 && i < itemCount - 1 ? 1 : 0);
        }

        return results;
    }
}
