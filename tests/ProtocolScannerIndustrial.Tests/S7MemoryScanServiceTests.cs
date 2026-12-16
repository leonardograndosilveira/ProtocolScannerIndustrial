using System.Buffers.Binary;
using Xunit;

namespace ProtocolScannerIndustrial.Tests;

public sealed class S7MemoryScanServiceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>DB1 64 B (DBW0 = 100, DBD4 = 25.0), DB10 40 B (DBW16 = 2620), DB20 10 B, plus M, I and Q bits.</summary>
    private static FakeS7Plc Plant(int pduSize = 240, ushort? acceptedTsap = null, int? silentRequest = null, int? silentFrom = null)
    {
        var plc = new FakeS7Plc
        {
            PduSize = pduSize, AcceptedTsap = acceptedTsap, SilentRequest = silentRequest, SilentFrom = silentFrom
        };
        plc.Dbs[1] = new byte[64];
        BinaryPrimitives.WriteInt16BigEndian(plc.Dbs[1], 100);
        BinaryPrimitives.WriteSingleBigEndian(plc.Dbs[1].AsSpan(4), 25.0f);
        plc.Dbs[10] = new byte[40];
        BinaryPrimitives.WriteInt16BigEndian(plc.Dbs[10].AsSpan(16), 2620);
        plc.Dbs[20] = new byte[10];
        plc.Dbs[20][9] = 7;
        plc.Merkers[10] = 0x05;
        plc.Inputs[0] = 0x08;
        plc.Outputs[4] = 0x81;
        return plc;
    }

    private static S7MemoryScanRequest Request() => new()
    {
        Host = "127.0.0.1",
        Tsap = 0x0103,
        DbFirst = 1,
        DbLast = 30,
        ConnectTimeoutMs = 500,
        ReplyTimeoutMs = 500
    };

    private static async Task<S7MemorySnapshot> ScanAsync(FakeS7Plc plc, S7MemoryScanRequest request, CancellationToken? ct = null)
    {
        await using var server = new FakeTcpServer(plc.ServeAsync);
        return await new S7MemoryScanService(server.Port).ScanAsync(request, ct ?? Ct);
    }

    private static Dictionary<string, S7ValueRow> Rows(S7MemorySnapshot snapshot, S7MemorySnapshot? previous = null) =>
        S7MemoryReport.Build(snapshot, previous, nonZeroOnly: true).ToDictionary(r => r.Address);

    [Theory]
    [InlineData(240)]
    [InlineData(120)]
    public async Task Scan_finds_the_dbs_and_reports_values_within_the_pdu(int pduSize)
    {
        var plc = Plant(pduSize);

        var snapshot = await ScanAsync(plc, Request());

        Assert.Empty(plc.Violations);
        Assert.Equal(plc.Requests, snapshot.Requests);
        Assert.InRange(plc.MaxJobLength, 1, pduSize);
        Assert.InRange(plc.MaxReplyLength, 1, pduSize);
        Assert.Equal([1, 10, 20], snapshot.DbsFound);
        Assert.Equal(27, snapshot.DbsAbsent);
        var rows = Rows(snapshot);
        Assert.Equal("100", rows["DB1.DBW0"].Integer);
        Assert.Equal("25", rows["DB1.DBD4"].RealOrBits);
        Assert.Equal("41C80000", rows["DB1.DBD4"].Hex);
        Assert.Equal("2620", rows["DB10.DBW16"].Integer);
        Assert.Equal("7", rows["DB20.DBW8"].Integer);
        Assert.Equal("M10.0, M10.2", rows["MB10"].RealOrBits);
        Assert.Equal("I0.3", rows["IB0"].RealOrBits);
        Assert.Equal("Q4.0, Q4.7", rows["QB4"].RealOrBits);
    }

    [Fact]
    public async Task Short_db_and_area_end_are_read_up_to_their_length()
    {
        var request = Request();
        request.MerkerLast = 300; // the fake CPU has 256 merker bytes

        var snapshot = await ScanAsync(Plant(), request);

        var db10 = Assert.Single(snapshot.Blocks, b => b.Db == 10);
        Assert.Equal(40, db10.Data.Length);
        Assert.Equal("first 40 of 64 bytes readable", db10.Note);
        Assert.Equal(256, snapshot.Blocks.Where(b => b.Area == Probes.S7Area.Merkers).Sum(b => b.Data.Length));
    }

    [Fact]
    public async Task Read_again_marks_changed_values_including_one_that_dropped_to_zero()
    {
        var plc = Plant();
        await using var server = new FakeTcpServer(plc.ServeAsync);
        var service = new S7MemoryScanService(server.Port);
        var first = await service.ScanAsync(Request(), Ct);
        BinaryPrimitives.WriteInt16BigEndian(plc.Dbs[10].AsSpan(16), 2655);
        plc.Outputs[4] = 0;

        var again = await service.ReadAgainAsync(Request(), first, Ct);

        var rows = Rows(again, first);
        Assert.Equal(("2655", "2620"), (rows["DB10.DBW16"].Integer, rows["DB10.DBW16"].Was));
        Assert.Equal(("0", "81 Q4.0, Q4.7"), (rows["QB4"].Integer, rows["QB4"].Was));
        Assert.Null(rows["DB1.DBW0"].Was);
        Assert.Empty(plc.Violations);
    }

    [Fact]
    public async Task Protected_db_is_noted_and_the_scan_goes_on()
    {
        var plc = Plant();
        plc.ProtectedDbs.Add(1);

        var snapshot = await ScanAsync(plc, Request());

        Assert.Contains("DB1: accessing the object not allowed", snapshot.Notes);
        Assert.Equal([10, 20], snapshot.DbsFound);
    }

    [Fact]
    public async Task Lost_reply_reconnects_and_retries_the_read()
    {
        var plc = Plant(silentRequest: 2);

        var snapshot = await ScanAsync(plc, Request());

        Assert.Empty(snapshot.Notes);
        Assert.Equal("2620", Rows(snapshot)["DB10.DBW16"].Integer);
    }

    [Fact]
    public async Task Refused_tsap_fails_with_endpoint_and_tsap()
    {
        var error = await Assert.ThrowsAsync<IOException>(() => ScanAsync(Plant(acceptedTsap: 0x0102), Request()));

        Assert.Contains("TSAP 0103", error.Message);
    }

    [Fact]
    public async Task Stop_returns_what_was_read_so_far()
    {
        var plc = Plant();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        plc.OnRequest = number =>
        {
            if (number == 3)
            {
                stop.Cancel();
            }
        };

        var snapshot = await ScanAsync(plc, Request(), stop.Token);

        Assert.Contains(snapshot.Notes, n => n.StartsWith("Stopped before the end"));
        Assert.Equal([1, 10, 20], snapshot.DbsFound);
    }

    [Fact]
    public async Task Stop_during_pass_two_keeps_the_values_already_read()
    {
        // PDU 120: requests 1-4 find the DBs, 5 reads DB1, 6 gets 0x05 for DB10, 7 starts its search.
        var plc = Plant(pduSize: 120);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        plc.OnRequest = number =>
        {
            if (number == 7)
            {
                stop.Cancel();
            }
        };

        var snapshot = await ScanAsync(plc, Request(), stop.Token);

        Assert.Contains(snapshot.Notes, n => n.StartsWith("Stopped before the end"));
        Assert.Equal("100", Rows(snapshot)["DB1.DBW0"].Integer);
    }

    [Fact]
    public async Task Cpu_that_stops_answering_keeps_the_values_already_read()
    {
        var snapshot = await ScanAsync(Plant(pduSize: 120, silentFrom: 6), Request());

        Assert.Contains(snapshot.Notes, n => n.StartsWith("Stopped early: No Read Var reply"));
        Assert.Equal("100", Rows(snapshot)["DB1.DBW0"].Integer);
    }

    [Fact]
    public async Task Long_db_chunks_stay_dword_aligned()
    {
        // PDU 240 allows 222-byte items; DB chunks must split at 220 so DBD220 stays whole.
        var plc = Plant();
        plc.Dbs[1] = new byte[300];
        BinaryPrimitives.WriteSingleBigEndian(plc.Dbs[1].AsSpan(220), 12.5f);
        BinaryPrimitives.WriteSingleBigEndian(plc.Dbs[1].AsSpan(224), -3.25f);
        var request = Request();
        (request.DbLast, request.DbBytes) = (1, 300);

        var rows = Rows(await ScanAsync(plc, request));

        Assert.Equal("12.5", rows["DB1.DBD220"].RealOrBits);
        Assert.Equal("-3.25", rows["DB1.DBD224"].RealOrBits);
        Assert.DoesNotContain("DB1.DBD222", rows.Keys);
    }

    [Fact]
    public async Task Chunks_past_the_end_of_an_area_are_skipped_with_one_note()
    {
        var request = Request();
        request.MerkerLast = 1023; // 5 chunks of up to 222 bytes; the fake CPU has 256 merker bytes

        var snapshot = await ScanAsync(Plant(), request);

        var merkerNotes = snapshot.Notes.Where(n => n.StartsWith("MB")).ToList();
        Assert.Equal(["MB444..1023: past the readable end, skipped"], merkerNotes);
        Assert.Equal("first 34 of 222 bytes readable", Assert.Single(snapshot.Blocks, b => b.Start == 222).Note);
    }

    [Theory]
    [InlineData(0, 10, 64, "DB numbers received 0..10")]
    [InlineData(5, 2, 64, "DB numbers received 5..2")]
    [InlineData(1, 10, 0, "Bytes per DB received 0")]
    public async Task Invalid_request_fails_with_context(int dbFirst, int dbLast, int dbBytes, string expected)
    {
        var request = Request();
        (request.DbFirst, request.DbLast, request.DbBytes) = (dbFirst, dbLast, dbBytes);

        var error = await Assert.ThrowsAsync<ArgumentException>(() => new S7MemoryScanService().ScanAsync(request, Ct));

        Assert.Contains(expected, error.Message);
    }
}
