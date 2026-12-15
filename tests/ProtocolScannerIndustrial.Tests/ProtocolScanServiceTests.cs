using System.Diagnostics;
using ProtocolScannerIndustrial.Probes;
using Xunit;

namespace ProtocolScannerIndustrial.Tests;

public sealed class ProtocolScanServiceTests
{
    private static readonly ScanRequest Loopback = new()
    {
        BaseIp = "127.0.0",
        StartHost = 1,
        EndHost = 1,
        ProbeTimeoutMs = 800,
        SignalCount = 3,
        ModbusStartRegister = 5,
        SrtpStartRegister = 10
    };

    private static async Task<ScanFinding> ScanSingleAsync(
        Func<int, IProtocolProbe> probeFor, Func<Stream, CancellationToken, Task> device, ScanRequest? overrides = null)
    {
        await using var server = new FakeTcpServer(device);
        var service = new ProtocolScanService([probeFor(server.Port)]);
        var request = Loopback;
        if (overrides is not null)
        {
            request = new ScanRequest
            {
                BaseIp = Loopback.BaseIp, StartHost = 1, EndHost = 1, ProbeTimeoutMs = Loopback.ProbeTimeoutMs,
                S7Rack = overrides.S7Rack, S7Slot = overrides.S7Slot
            };
        }

        var summary = await service.ScanAsync(request, TestContext.Current.CancellationToken);
        return Assert.Single(summary.FlatFindings);
    }

    private static string[] Values(ScanFinding finding) => finding.Signals.Select(s => s.Value).ToArray();

    [Fact]
    public async Task Modbus_device_is_confirmed_and_holding_registers_are_read()
    {
        var finding = await ScanSingleAsync(p => new ModbusTcpProbe(p), FakeDevices.ModbusAsync);

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Equal(["HR[5]", "HR[6]", "HR[7]"], finding.Signals.Select(s => s.Address));
        Assert.Equal(["50", "60", "70"], Values(finding));
    }

    [Fact]
    public async Task Modbus_exception_reply_still_confirms_the_protocol()
    {
        var finding = await ScanSingleAsync(p => new ModbusTcpProbe(p), FakeDevices.ModbusExceptionAsync);

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Contains("exception 0x02", finding.Detail);
        Assert.Empty(finding.Signals);
    }

    [Fact]
    public async Task Srtp_device_is_confirmed_and_r_registers_are_read()
    {
        var finding = await ScanSingleAsync(p => new GeSrtpProbe(p), FakeDevices.SrtpAsync);

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Equal(["%R10", "%R11", "%R12"], finding.Signals.Select(s => s.Address));
        Assert.Equal(["1010", "1011", "1012"], Values(finding));
    }

    [Fact]
    public async Task S7_device_is_confirmed_with_pdu_size_and_order_number()
    {
        var finding = await ScanSingleAsync(p => new SiemensS7Probe(p), FakeDevices.S7Async);

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Contains("PDU 240", finding.Detail);
        Assert.Equal([FakeDevices.S7OrderNumber], Values(finding));
    }

    [Fact]
    public async Task S7_tries_the_requested_slot_first()
    {
        await using var server = new FakeTcpServer(FakeDevices.S7Cpu());
        var request = new ScanRequest { BaseIp = "127.0.0", StartHost = 1, EndHost = 1, S7Slot = 5 };

        var summary = await new ProtocolScanService([new SiemensS7Probe(server.Port)])
            .ScanAsync(request, TestContext.Current.CancellationToken);

        Assert.Contains("TSAP 0105: rack 0, slot 5", Assert.Single(summary.FlatFindings).Detail);
    }

    [Fact]
    public async Task S7_builds_the_requested_tsap_from_rack_and_slot()
    {
        // TSAP low byte = rack * 32 + slot: rack 1, slot 2 -> 0x22.
        var finding = await ScanSingleAsync(
            p => new SiemensS7Probe(p), FakeDevices.S7Cpu(0x0122), new ScanRequest { S7Rack = 1, S7Slot = 2 });

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Contains("TSAP 0122: rack 1, slot 2", finding.Detail);
    }

    [Fact]
    public async Task S7_falls_back_to_slot_3_when_slot_2_is_refused()
    {
        // MPI gateway case: the PLC sits at MPI address 3, mapped to slot 3.
        var finding = await ScanSingleAsync(p => new SiemensS7Probe(p), FakeDevices.S7Cpu(0x0103));

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Contains("TSAP 0103: rack 0, slot 3", finding.Detail);
        Assert.Equal([FakeDevices.S7OrderNumber], Values(finding));
    }

    [Fact]
    public async Task S7_falls_back_when_the_cpu_hangs_up_on_a_wrong_tsap()
    {
        var finding = await ScanSingleAsync(p => new SiemensS7Probe(p), FakeDevices.S7Cpu(0x0101, hangUpOnRefuse: true));

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Contains("TSAP 0101", finding.Detail);
    }

    [Fact]
    public async Task S7_lists_every_tsap_tried_when_all_are_refused()
    {
        var finding = await ScanSingleAsync(p => new SiemensS7Probe(p), FakeDevices.S7Cpu(0x0300));

        Assert.Equal(ScanStatus.Open, finding.Status);
        Assert.Contains("TSAP 0102, 0101, 0100, 0103, 0200", finding.Detail);
    }

    [Fact]
    public async Task EtherNetIp_device_is_confirmed_with_identity()
    {
        var finding = await ScanSingleAsync(p => new EtherNetIpProbe(p), FakeDevices.EtherNetIpAsync);

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        var identity = finding.Signals.ToDictionary(s => s.Address, s => s.Value);
        Assert.Equal(FakeDevices.EnipProductName, identity["Product name"]);
        Assert.Equal("1", identity["Vendor ID"]);
        Assert.Equal("20.11", identity["Revision"]);
        Assert.Equal("0x12345678", identity["Serial"]);
    }

    [Fact]
    public async Task Truncated_modbus_reply_is_open_and_does_not_abort_the_scan()
    {
        var finding = await ScanSingleAsync(p => new ModbusTcpProbe(p), FakeDevices.ModbusTruncatedAsync);

        Assert.Equal(ScanStatus.Open, finding.Status);
        Assert.Contains("not MBAP", finding.Detail);
    }

    [Fact]
    public async Task Srtp_stays_confirmed_when_reads_go_unanswered_after_init()
    {
        var finding = await ScanSingleAsync(p => new GeSrtpProbe(p), FakeDevices.SrtpInitOnlyAsync);

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Contains("%R10 read failed (no reply", finding.Detail);
        Assert.Empty(finding.Signals);
    }

    [Fact]
    public async Task S7_stays_confirmed_when_the_szl_read_is_dropped()
    {
        var finding = await ScanSingleAsync(p => new SiemensS7Probe(p), FakeDevices.S7WithoutSzlAsync);

        Assert.Equal(ScanStatus.Confirmed, finding.Status);
        Assert.Contains("SZL 0x0011 not readable (peer closed", finding.Detail);
    }

    public static TheoryData<string> ProbeNames => ["modbus", "srtp", "s7", "enip"];

    private static IProtocolProbe ProbeNamed(string name, int port) => name switch
    {
        "modbus" => new ModbusTcpProbe(port),
        "srtp" => new GeSrtpProbe(port),
        "s7" => new SiemensS7Probe(port),
        "enip" => new EtherNetIpProbe(port),
        _ => throw new ArgumentOutOfRangeException(nameof(name), name, "unknown probe")
    };

    [Theory]
    [MemberData(nameof(ProbeNames))]
    public async Task Other_service_on_the_port_is_open_but_not_confirmed(string probe)
    {
        var finding = await ScanSingleAsync(p => ProbeNamed(probe, p), FakeDevices.GarbageAsync);

        Assert.Equal(ScanStatus.Open, finding.Status);
        Assert.Empty(finding.Signals);
    }

    [Theory]
    [MemberData(nameof(ProbeNames))]
    public async Task Silent_peer_times_out_as_open_within_the_probe_budget(string probe)
    {
        var clock = Stopwatch.StartNew();
        var finding = await ScanSingleAsync(p => ProbeNamed(probe, p), FakeDevices.SilentAsync);

        Assert.Equal(ScanStatus.Open, finding.Status);
        Assert.Contains("within 800 ms", finding.Detail);
        Assert.True(clock.ElapsedMilliseconds < 3000, $"took {clock.ElapsedMilliseconds} ms, expected < 3000");
    }

    [Fact]
    public async Task Closed_port_produces_no_finding()
    {
        int port;
        await using (var server = new FakeTcpServer(FakeDevices.SilentAsync))
        {
            port = server.Port;
        }

        var summary = await new ProtocolScanService([new ModbusTcpProbe(port)])
            .ScanAsync(Loopback, TestContext.Current.CancellationToken);

        Assert.Empty(summary.FlatFindings);
        Assert.Equal(0, summary.HostsReachable);
    }

    [Theory]
    [InlineData("192.168")]
    [InlineData("10.0.0.5")]
    [InlineData("abc.def.ghi")]
    public async Task Invalid_base_ip_fails_with_context(string baseIp)
    {
        var service = new ProtocolScanService([new ModbusTcpProbe()]);
        var request = new ScanRequest { BaseIp = baseIp };

        var error = await Assert.ThrowsAsync<ArgumentException>(() => service.ScanAsync(request, TestContext.Current.CancellationToken));
        Assert.Contains($"'{baseIp}'", error.Message);
    }
}
