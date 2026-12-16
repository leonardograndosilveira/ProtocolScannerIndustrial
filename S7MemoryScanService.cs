using System.Diagnostics;
using ProtocolScannerIndustrial.Probes;

namespace ProtocolScannerIndustrial;

/// <summary>
/// Reads a CPU's memory over one S7 connection, read-only (Read Var only). Pass 1 probes
/// one byte of every DB in range to learn which exist; pass 2 reads the DBs found and the
/// M, I and Q ranges in PDU-sized requests. An item past the end of a DB or area fails
/// whole (0x05), so it is retried at halved lengths to read the bytes that do exist.
/// </summary>
public sealed class S7MemoryScanService(int s7Port = 102)
{
    // S7ANY addresses are byte * 8 + bit in 24 bits with a 16-bit byte field (Wireshark mask 0x07FFF8).
    private const int MaxByteAddress = 65535;
    private const int MaxDbBytes = 8192;

    /// <summary>
    /// Throws for a bad request or when the CPU cannot be reached. Once connected, a later
    /// failure or a Stop returns the bytes read so far, with the reason in the notes.
    /// </summary>
    public async Task<S7MemorySnapshot> ScanAsync(
        S7MemoryScanRequest request, CancellationToken cancellationToken = default, IProgress<int>? requestsSent = null)
    {
        Validate(request);
        var clock = Stopwatch.StartNew();
        using var session = await OpenAsync(request, requestsSent, cancellationToken);
        var scan = new ScanState();
        await RunAsync(scan, async () =>
        {
            await FindDbsAsync(session, request, scan, cancellationToken);
            await ReadBlocksAsync(session, PlanItems(request, scan.DbsFound, session.PduSize), scan, cancellationToken);
        }, cancellationToken);
        return scan.ToSnapshot(session, clock.Elapsed);
    }

    /// <summary>Reads the same blocks as <paramref name="previous"/> again, for change detection.</summary>
    public async Task<S7MemorySnapshot> ReadAgainAsync(
        S7MemoryScanRequest request, S7MemorySnapshot previous, CancellationToken cancellationToken = default,
        IProgress<int>? requestsSent = null)
    {
        Validate(request);
        var clock = Stopwatch.StartNew();
        using var session = await OpenAsync(request, requestsSent, cancellationToken);
        var scan = new ScanState { DbsAbsent = previous.DbsAbsent };
        scan.DbsFound.AddRange(previous.DbsFound);
        var items = previous.Blocks.Where(b => b.Data.Length > 0)
            .Select(b => new S7ReadItem(b.Area, b.Db, b.Start, b.Data.Length)).ToList();
        await RunAsync(scan, () => ReadBlocksAsync(session, items, scan, cancellationToken), cancellationToken);
        return scan.ToSnapshot(session, clock.Elapsed);
    }

    private Task<S7ReadSession> OpenAsync(
        S7MemoryScanRequest request, IProgress<int>? requestsSent, CancellationToken cancellationToken) =>
        S7ReadSession.OpenAsync(StationSweepService.ValidateHost(request.Host), s7Port, request.Tsap,
            Math.Clamp(request.ConnectTimeoutMs, 100, 5000), Math.Clamp(request.ReplyTimeoutMs, 200, 30000),
            requestsSent, cancellationToken);

    private static async Task RunAsync(ScanState scan, Func<Task> work, CancellationToken cancellationToken)
    {
        try
        {
            await work();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            scan.Notes.Add("Stopped before the end; showing what was read.");
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or InvalidDataException)
        {
            scan.Notes.Add($"Stopped early: {ex.Message}");
        }
    }

    private static void Validate(S7MemoryScanRequest r)
    {
        CheckRange("DB numbers", r.DbFirst, r.DbLast, 1, MaxByteAddress);
        CheckRange("Merker bytes", r.MerkerFirst, r.MerkerLast, 0, MaxByteAddress);
        CheckRange("Input bytes", r.InputFirst, r.InputLast, 0, MaxByteAddress);
        CheckRange("Output bytes", r.OutputFirst, r.OutputLast, 0, MaxByteAddress);
        if (r.DbBytes is < 1 or > MaxDbBytes)
        {
            throw new ArgumentException($"Bytes per DB received {r.DbBytes}, expected 1..{MaxDbBytes}");
        }
    }

    private static void CheckRange(string name, int first, int last, int min, int max)
    {
        if (first < min || last > max || first > last)
        {
            throw new ArgumentException($"{name} received {first}..{last}, expected a range within {min}..{max}");
        }
    }

    private static async Task FindDbsAsync(S7ReadSession session, S7MemoryScanRequest r, ScanState scan, CancellationToken ct)
    {
        var probes = Enumerable.Range(r.DbFirst, r.DbLast - r.DbFirst + 1)
            .Select(db => new S7ReadItem(S7Area.DataBlock, db, 0, 1)).ToList();
        await foreach (var (item, result) in session.ReadAsync(probes, ct))
        {
            switch (result.ReturnCode)
            {
                case S7ReadVar.Ok: scan.DbsFound.Add(item.Db); break;
                case S7ReadVar.ObjectDoesNotExist: scan.DbsAbsent++; break;
                case S7ReadVar.InvalidAddress: scan.Notes.Add($"DB{item.Db} exists but holds no bytes"); break;
                default: scan.Notes.Add($"DB{item.Db}: {S7ReadVar.Describe(result.ReturnCode)}"); break;
            }
        }
    }

    private static List<S7ReadItem> PlanItems(S7MemoryScanRequest r, IEnumerable<int> dbs, int pduSize)
    {
        var max = S7ReadVar.MaxItemBytes(pduSize);
        // DB chunks start on multiples of 4 so a DWORD (REAL) never straddles two chunks.
        var dbMax = max & ~3;
        return
        [
            .. dbs.SelectMany(db => Chunks(S7Area.DataBlock, db, 0, r.DbBytes, dbMax)),
            .. Chunks(S7Area.Merkers, 0, r.MerkerFirst, r.MerkerLast - r.MerkerFirst + 1, max),
            .. Chunks(S7Area.Inputs, 0, r.InputFirst, r.InputLast - r.InputFirst + 1, max),
            .. Chunks(S7Area.Outputs, 0, r.OutputFirst, r.OutputLast - r.OutputFirst + 1, max)
        ];
    }

    private static IEnumerable<S7ReadItem> Chunks(S7Area area, int db, int start, int length, int max)
    {
        for (var offset = 0; offset < length; offset += max)
        {
            yield return new S7ReadItem(area, db, start + offset, Math.Min(max, length - offset));
        }
    }

    private static async Task ReadBlocksAsync(
        S7ReadSession session, List<S7ReadItem> items, ScanState scan, CancellationToken ct)
    {
        // Once a DB or area ends (0x05), its later chunks are past the end too: skip the search.
        var ended = new Dictionary<(S7Area, int), (int First, int Last)?>();
        try
        {
            await foreach (var (item, result) in session.ReadAsync(items, ct))
            {
                var key = (item.Area, item.Db);
                if (result.IsOk)
                {
                    scan.Blocks.Add(new S7MemoryBlock(item.Area, item.Db, item.Start, result.Data));
                }
                else if (result.ReturnCode != S7ReadVar.InvalidAddress)
                {
                    scan.Notes.Add($"{Label(item)}: {S7ReadVar.Describe(result.ReturnCode)}");
                }
                else if (ended.TryGetValue(key, out var skipped))
                {
                    var last = item.Start + item.Length - 1;
                    ended[key] = (skipped?.First ?? item.Start, last);
                }
                else
                {
                    ended[key] = null;
                    await AddPrefixAsync(session, item, scan, ct);
                }
            }
        }
        finally
        {
            foreach (var ((area, db), range) in ended)
            {
                if (range is { } r)
                {
                    scan.Notes.Add($"{Label(new S7ReadItem(area, db, r.First, r.Last - r.First + 1))}: past the readable end, skipped");
                }
            }
        }
    }

    private static async Task AddPrefixAsync(S7ReadSession session, S7ReadItem item, ScanState scan, CancellationToken ct)
    {
        var data = await ReadLongestPrefixAsync(session, item, ct);
        if (data.Length == 0)
        {
            scan.Notes.Add($"{Label(item)}: invalid address, nothing readable");
            return;
        }

        scan.Blocks.Add(new S7MemoryBlock(item.Area, item.Db, item.Start, data,
            $"first {data.Length} of {item.Length} bytes readable"));
    }

    /// <summary>Binary search for the longest readable prefix; about log2(length) single-item reads.</summary>
    private static async Task<byte[]> ReadLongestPrefixAsync(S7ReadSession session, S7ReadItem item, CancellationToken ct)
    {
        var (readable, failing, best) = (0, item.Length, Array.Empty<byte>());
        while (failing - readable > 1)
        {
            var length = (readable + failing) / 2;
            var result = await session.ReadOneAsync(item with { Length = length }, ct);
            if (result.IsOk)
            {
                (readable, best) = (length, result.Data);
            }
            else if (result.ReturnCode == S7ReadVar.InvalidAddress)
            {
                failing = length;
            }
            else
            {
                break;
            }
        }

        return best;
    }

    internal static string Label(S7ReadItem item)
    {
        var end = item.Start + item.Length - 1;
        return item.Area == S7Area.DataBlock
            ? $"DB{item.Db} bytes {item.Start}..{end}"
            : $"{S7MemoryReport.Prefix(item.Area)}B{item.Start}..{end}";
    }

    private sealed class ScanState
    {
        public List<S7MemoryBlock> Blocks { get; } = [];
        public List<int> DbsFound { get; } = [];
        public int DbsAbsent { get; set; }
        public List<string> Notes { get; } = [];

        public S7MemorySnapshot ToSnapshot(S7ReadSession session, TimeSpan elapsed) =>
            new(Blocks, DbsFound, DbsAbsent, Notes, session.Requests, elapsed, session.PduSize);
    }
}
