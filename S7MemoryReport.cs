using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using ProtocolScannerIndustrial.Probes;

namespace ProtocolScannerIndustrial;

/// <summary>
/// Turns read bytes into rows with one fixed rule, because S7 replies carry no data types:
/// I, Q and M are listed per byte with the bits set; a DB is walked in words from offset 0,
/// and a 4-byte-aligned DWORD that reads as a plausible REAL becomes one DBD row instead of
/// two DBW rows. Changes are found on raw bytes, so a value that drops to 0 still shows.
/// </summary>
public static class S7MemoryReport
{
    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

    public static string Prefix(S7Area area) => area switch
    {
        S7Area.Inputs => "I",
        S7Area.Outputs => "Q",
        S7Area.Merkers => "M",
        _ => "DB"
    };

    public static IReadOnlyList<S7ValueRow> Build(S7MemorySnapshot current, S7MemorySnapshot? previous, bool nonZeroOnly)
    {
        var before = previous?.Blocks.ToDictionary(b => (b.Area, b.Db, b.Start), b => b.Data) ?? [];
        var rows = new List<S7ValueRow>();
        foreach (var block in current.Blocks)
        {
            var old = before.GetValueOrDefault((block.Area, block.Db, block.Start));
            var spans = block.Area == S7Area.DataBlock ? DbSpans(block.Start, block.Data) : ByteSpans(block.Data.Length);
            foreach (var (offset, length) in spans)
            {
                var bytes = block.Data.AsSpan(offset, length);
                var oldBytes = old is not null && old.Length >= offset + length ? old.AsSpan(offset, length) : default;
                var changed = old is not null && !bytes.SequenceEqual(oldBytes);
                if (nonZeroOnly && !changed && !bytes.ContainsAnyExcept((byte)0))
                {
                    continue;
                }

                rows.Add(Row(block, offset, bytes, changed ? Reading(block, offset, oldBytes) : null));
            }
        }

        return rows;
    }

    /// <summary>CSV with the raw hex, for spreadsheets; quotes fields that need it.</summary>
    public static string ToCsv(IEnumerable<S7ValueRow> rows)
    {
        var csv = new StringBuilder("Address,Hex,INT,REAL or bits,Was\n");
        foreach (var row in rows)
        {
            csv.AppendJoin(',', new[] { row.Address, row.Hex, row.Integer, row.RealOrBits, row.Was ?? "" }.Select(Quote)).Append('\n');
        }

        return csv.ToString();
    }

    /// <summary>Finite, normal and between 0.001 and 10^7 in size: two packed INTs rarely land there.</summary>
    public static bool IsPlausibleReal(uint raw, out float value)
    {
        value = BitConverter.UInt32BitsToSingle(raw);
        var size = Math.Abs(value);
        return float.IsNormal(value) && size is >= 1e-3f and <= 1e7f;
    }

    private static IEnumerable<(int Offset, int Length)> ByteSpans(int length) =>
        Enumerable.Range(0, length).Select(i => (i, 1));

    /// <summary>Word spans of a DB block; alignment is taken from the DB address, not the block.</summary>
    private static IEnumerable<(int Offset, int Length)> DbSpans(int start, byte[] data)
    {
        var offset = 0;
        while (offset < data.Length)
        {
            var isReal = (start + offset) % 4 == 0 && offset + 4 <= data.Length
                         && IsPlausibleReal(BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset)), out _);
            var length = isReal ? 4 : Math.Min(2, data.Length - offset);
            yield return (offset, length);
            offset += length;
        }
    }

    private static S7ValueRow Row(S7MemoryBlock block, int offset, ReadOnlySpan<byte> bytes, string? was)
    {
        var address = block.Start + offset;
        var hex = Convert.ToHexString(bytes);
        return bytes.Length switch
        {
            4 => new($"DB{block.Db}.DBD{address}", hex, BinaryPrimitives.ReadInt32BigEndian(bytes).ToString(Invariant),
                Real(bytes), was),
            2 => new($"DB{block.Db}.DBW{address}", hex, BinaryPrimitives.ReadInt16BigEndian(bytes).ToString(Invariant), "", was),
            _ when block.Area == S7Area.DataBlock => new($"DB{block.Db}.DBB{address}", hex, bytes[0].ToString(Invariant), "", was),
            _ => new($"{Prefix(block.Area)}B{address}", hex, bytes[0].ToString(Invariant), Bits(block.Area, address, bytes[0]), was)
        };
    }

    /// <summary>The previous value in the reading its row uses, for the Was column.</summary>
    private static string Reading(S7MemoryBlock block, int offset, ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0)
        {
            return "not read";
        }

        var row = Row(block, offset, bytes, null);
        return bytes.Length == 4 ? row.RealOrBits : block.Area == S7Area.DataBlock ? row.Integer : $"{row.Hex} {row.RealOrBits}".Trim();
    }

    private static string Real(ReadOnlySpan<byte> bytes) =>
        BitConverter.UInt32BitsToSingle(BinaryPrimitives.ReadUInt32BigEndian(bytes)).ToString("G7", Invariant);

    private static string Bits(S7Area area, int address, byte value) =>
        string.Join(", ", Enumerable.Range(0, 8).Where(bit => (value >> bit & 1) == 1).Select(bit => $"{Prefix(area)}{address}.{bit}"));

    private static string Quote(string field) =>
        field.IndexOfAny([',', '"', '\n']) < 0 ? field : $"\"{field.Replace("\"", "\"\"")}\"";
}
