using Xunit;

namespace ProtocolScannerIndustrial.Tests;

public sealed class StationSweepServiceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static StationSweepRequest Request(StationProtocol protocol, int first, int last) => new()
    {
        Host = "127.0.0.1",
        Protocol = protocol,
        FirstStation = first,
        LastStation = last,
        ConnectTimeoutMs = 500,
        ReplyTimeoutMs = 200
    };

    private static async Task<List<StationResult>> SweepAsync(
        Func<Stream, CancellationToken, Task> device, StationSweepRequest request)
    {
        await using var server = new FakeTcpServer(device);
        var service = new StationSweepService(modbusPort: server.Port, s7Port: server.Port);
        var results = new List<StationResult>();
        await foreach (var result in service.SweepAsync(request, Ct))
        {
            results.Add(result);
        }

        return results;
    }

    [Fact]
    public async Task Modbus_gateway_sweep_classifies_each_unit()
    {
        var gateway = FakeGateways.ModbusGateway(new Dictionary<byte, GatewayReply>
        {
            [1] = new(),
            [2] = new(ExceptionCode: 0x0B),
            [3] = new(),
            [4] = new(ExceptionCode: 0x02)
        });

        var results = await SweepAsync(gateway, Request(StationProtocol.Modbus, 1, 5));

        Assert.Equal(["unit 1", "unit 2", "unit 3", "unit 4", "unit 5"], results.Select(r => r.Station));
        Assert.Equal(
            [StationStatus.Answered, StationStatus.Refused, StationStatus.Answered, StationStatus.Answered, StationStatus.NoReply],
            results.Select(r => r.Status));
        Assert.Equal("HR[0]=100", results[0].Value);
        Assert.Equal("HR[0]=300", results[2].Value);
        Assert.Contains("0x0B", results[1].Detail);
        Assert.Contains("0x02", results[3].Detail);
    }

    [Fact]
    public async Task Modbus_late_reply_is_not_credited_to_the_next_unit()
    {
        var gateway = FakeGateways.ModbusGateway(new Dictionary<byte, GatewayReply>
        {
            [2] = new(DelayMs: 500),
            [3] = new()
        });

        var results = await SweepAsync(gateway, Request(StationProtocol.Modbus, 2, 3));

        Assert.Equal(StationStatus.NoReply, results[0].Status);
        Assert.Equal(StationStatus.Answered, results[1].Status);
        Assert.Equal("HR[0]=300", results[1].Value);
    }

    [Fact]
    public async Task Modbus_reads_the_requested_register()
    {
        var gateway = FakeGateways.ModbusGateway(new Dictionary<byte, GatewayReply> { [7] = new() });
        var request = Request(StationProtocol.Modbus, 7, 7);
        request.ModbusRegister = 40;

        var result = Assert.Single(await SweepAsync(gateway, request));

        Assert.Equal("HR[40]=740", result.Value);
    }

    [Fact]
    public async Task Device_that_ignores_the_unit_id_is_called_out_in_the_summary()
    {
        var results = await SweepAsync(FakeDevices.ModbusAsync, Request(StationProtocol.Modbus, 1, 3));

        Assert.All(results, r => Assert.Equal(StationStatus.Answered, r.Status));
        Assert.Contains("ignore the station address", StationSweepService.Summarize(results));
    }

    [Fact]
    public async Task Healthy_bus_where_every_unit_answers_is_not_called_out()
    {
        var gateway = FakeGateways.ModbusGateway(new Dictionary<byte, GatewayReply> { [1] = new(), [2] = new(), [3] = new() });

        var results = await SweepAsync(gateway, Request(StationProtocol.Modbus, 1, 3));

        Assert.Equal("3 answered", StationSweepService.Summarize(results));
    }

    [Fact]
    public void Summary_counts_each_status()
    {
        StationResult[] results =
        [
            new("unit 1", StationStatus.Answered, ""),
            new("unit 2", StationStatus.Refused, ""),
            new("unit 3", StationStatus.NoReply, ""),
            new("unit 4", StationStatus.NoReply, "")
        ];

        Assert.Equal("1 answered, 1 refused, 2 no reply", StationSweepService.Summarize(results));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task S7_sweep_reports_only_the_slot_the_cpu_accepts(bool hangUpOnRefuse)
    {
        var results = await SweepAsync(FakeDevices.S7Cpu(0x0103, hangUpOnRefuse), Request(StationProtocol.S7, 0, 5));

        Assert.Equal(6, results.Count);
        var answered = Assert.Single(results, r => r.Status == StationStatus.Answered);
        Assert.Equal("rack 0 slot 3", answered.Station);
        Assert.Equal(FakeDevices.S7OrderNumber, answered.Value);
        Assert.All(results.Where(r => r != answered), r => Assert.Equal(StationStatus.Refused, r.Status));
    }

    [Fact]
    public async Task S7_sweep_uses_the_requested_rack()
    {
        var request = Request(StationProtocol.S7, 2, 2);
        request.S7Rack = 1;

        var result = Assert.Single(await SweepAsync(FakeDevices.S7Cpu(0x0122), request));

        Assert.Equal(StationStatus.Answered, result.Status);
        Assert.Contains("TSAP 0122", result.Detail);
    }

    public static TheoryData<string> AcceptThenFail => ["bad setup reply", "silent", "closed"];

    [Theory]
    [MemberData(nameof(AcceptThenFail))]
    public async Task S7_failure_after_the_cotp_accept_is_reported_as_accepted(string peer)
    {
        Func<Stream, CancellationToken, Task> device = peer switch
        {
            "bad setup reply" => FakeGateways.S7CotpOnlyAsync,
            "silent" => FakeGateways.S7AcceptThenSilentAsync,
            _ => FakeGateways.S7AcceptThenCloseAsync
        };

        var result = Assert.Single(await SweepAsync(device, Request(StationProtocol.S7, 2, 2)));

        Assert.Equal(StationStatus.Accepted, result.Status);
        Assert.Contains("TSAP 0102", result.Detail);
    }

    [Fact]
    public async Task Closed_port_fails_with_host_and_port()
    {
        int port;
        await using (var server = new FakeTcpServer(FakeDevices.SilentAsync))
        {
            port = server.Port;
        }

        var service = new StationSweepService(modbusPort: port);
        var error = await Assert.ThrowsAsync<IOException>(async () =>
        {
            await foreach (var _ in service.SweepAsync(Request(StationProtocol.Modbus, 1, 2), Ct))
            {
            }
        });

        Assert.Contains($"127.0.0.1:{port}", error.Message);
    }

    [Fact]
    public async Task Stopping_keeps_the_results_found_so_far()
    {
        await using var server = new FakeTcpServer(FakeDevices.ModbusAsync);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var results = new List<StationResult>();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var result in new StationSweepService(modbusPort: server.Port)
                               .SweepAsync(Request(StationProtocol.Modbus, 1, 20), stop.Token))
            {
                results.Add(result);
                if (results.Count == 2)
                {
                    await stop.CancelAsync();
                }
            }
        });

        Assert.Equal(2, results.Count);
    }

    [Theory]
    [InlineData("192.168.1", StationProtocol.Modbus, 1, 2, "'192.168.1'")]
    [InlineData("127.0.0.1", StationProtocol.Modbus, 5, 2, "first station 5")]
    [InlineData("127.0.0.1", StationProtocol.Modbus, 0, 2, "received 0..2, expected 1..247")]
    [InlineData("127.0.0.1", StationProtocol.Modbus, 1, 248, "received 1..248, expected 1..247")]
    [InlineData("127.0.0.1", StationProtocol.S7, 0, 32, "received 0..32, expected 0..31")]
    public async Task Invalid_request_fails_with_context(
        string host, StationProtocol protocol, int first, int last, string expected)
    {
        var request = Request(protocol, first, last);
        request.Host = host;

        var error = await Assert.ThrowsAsync<ArgumentException>(async () =>
        {
            await foreach (var _ in new StationSweepService().SweepAsync(request, Ct))
            {
            }
        });

        Assert.Contains(expected, error.Message);
    }

    [Fact]
    public void Worst_case_duration_covers_connect_and_reply_per_station()
    {
        var request = Request(StationProtocol.Modbus, 1, 10);

        Assert.Equal(TimeSpan.FromMilliseconds(10 * (500 + 200)), StationSweepService.WorstCase(request));
    }
}
