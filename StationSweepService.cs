using System.Net;
using System.Runtime.CompilerServices;
using ProtocolScannerIndustrial.Probes;

namespace ProtocolScannerIndustrial;

/// <summary>
/// Finds which station addresses answer behind one IP: Modbus unit ids behind a serial
/// gateway, or S7 slots (MPI addresses on MPI gateways). Stations are tried one at a time,
/// because a gateway serialises its bus and a CPU has few connection slots. Read-only:
/// FC03, and COTP connect, S7 setup and SZL read.
/// </summary>
public sealed class StationSweepService(int modbusPort = 502, int s7Port = 102)
{
    // Modbus spec gateway exceptions: 0x0A path unavailable, 0x0B target device failed to
    // respond. The gateway is there; no station answers at that unit id.
    private static readonly byte[] GatewayExceptions = [0x0A, 0x0B];

    // Arbitrary high byte so sweep requests are easy to spot in a capture.
    private const ushort TransactionBase = 0x5700;

    public static TimeSpan WorstCase(StationSweepRequest request) =>
        TimeSpan.FromMilliseconds((long)Math.Max(0, request.LastStation - request.FirstStation + 1)
                                  * (ConnectTimeout(request) + ReplyTimeout(request)));

    public static string Summarize(IReadOnlyCollection<StationResult> results)
    {
        (string Status, string Label)[] order =
        [
            (StationStatus.Answered, "answered"), (StationStatus.Accepted, "accepted"),
            (StationStatus.Refused, "refused"), (StationStatus.NoReply, "no reply")
        ];
        var counts = string.Join(", ", order
            .Select(o => (o.Label, Count: results.Count(r => r.Status == o.Status)))
            .Where(c => c.Count > 0)
            .Select(c => $"{c.Count} {c.Label}"));
        // Same status and same value everywhere: a healthy bus gives different values per slave.
        var looksAddressless = results.Count > 1 && results.All(r => r.Status == StationStatus.Answered)
                               && results.Select(r => r.Value).Distinct().Count() == 1;
        if (looksAddressless)
        {
            return $"{counts}. Every station answered with the same value: the device may ignore the station "
                   + "address, so these are probably not separate stations.";
        }

        return counts.Length == 0 ? "No stations swept." : counts;
    }

    /// <summary>
    /// Streams one result per station. Throws <see cref="ArgumentException"/> for a bad
    /// request and <see cref="IOException"/> when the port does not accept a first connection.
    /// </summary>
    public IAsyncEnumerable<StationResult> SweepAsync(StationSweepRequest request, CancellationToken cancellationToken = default)
    {
        var host = ValidateHost(request.Host);
        ValidateRange(request);
        return request.Protocol == StationProtocol.Modbus
            ? SweepModbusAsync(host, request, cancellationToken)
            : SweepS7Async(host, request, cancellationToken);
    }

    private static int ConnectTimeout(StationSweepRequest request) => Math.Clamp(request.ConnectTimeoutMs, 100, 5000);

    private static int ReplyTimeout(StationSweepRequest request) => Math.Clamp(request.ReplyTimeoutMs, 100, 10000);

    internal static string ValidateHost(string host)
    {
        var trimmed = host.Trim();
        // IPAddress.TryParse accepts "192.168.1" as 192.168.0.1, so require four octets.
        var isIpv4 = trimmed.Split('.').Length == 4 && IPAddress.TryParse(trimmed, out _);
        return isIpv4
            ? trimmed
            : throw new ArgumentException($"Host '{host}' is invalid, expected an IPv4 address such as 192.168.1.10");
    }

    private static void ValidateRange(StationSweepRequest request)
    {
        var (name, min, max) = request.Protocol == StationProtocol.Modbus ? ("Modbus unit id", 1, 247) : ("S7 slot", 0, 31);
        var (first, last) = (request.FirstStation, request.LastStation);
        if (first > last)
        {
            throw new ArgumentException($"{name}: first station {first} is after last station {last}");
        }

        if (first < min || last > max)
        {
            throw new ArgumentException($"{name} range received {first}..{last}, expected {min}..{max}");
        }

        if (request.Protocol == StationProtocol.S7 && request.S7Rack is < 0 or > 7)
        {
            throw new ArgumentException($"S7 rack received {request.S7Rack}, expected 0..7");
        }
    }

    private static IOException Unreachable(string host, int port, int timeoutMs) =>
        new($"No TCP connection to {host}:{port} within {timeoutMs} ms; check the IP and that the port is open");

    private async IAsyncEnumerable<StationResult> SweepModbusAsync(
        string host, StationSweepRequest request, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        using var connection = new TcpProbeConnection(host, modbusPort, ConnectTimeout(request));
        var isOpen = await connection.TryOpenAsync(cancellationToken)
            ? true
            : throw Unreachable(host, modbusPort, ConnectTimeout(request));
        for (var unit = request.FirstStation; unit <= request.LastStation; unit++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!isOpen && !(isOpen = await connection.TryOpenAsync(cancellationToken)))
            {
                yield return new($"unit {unit}", StationStatus.NoReply, $"Reconnect to {host}:{modbusPort} failed");
                continue;
            }

            var (result, streamUsable) = await ReadModbusUnitAsync(connection.Stream, (byte)unit, request, cancellationToken);
            // After a timeout or bad frame the stream position is unknown: start clean.
            isOpen = streamUsable;
            yield return result;
        }
    }

    private static async Task<(StationResult Result, bool StreamUsable)> ReadModbusUnitAsync(
        Stream stream, byte unit, StationSweepRequest request, CancellationToken cancellationToken)
    {
        var station = $"unit {unit}";
        var register = Math.Clamp(request.ModbusRegister, 0, ushort.MaxValue);
        using var deadline = Deadline(ReplyTimeout(request), cancellationToken);
        var (reply, failure) = await TryExchangeAsync(
            () => ModbusTcpProbe.ReadHoldingRegistersAsync(stream, (ushort)(TransactionBase + unit), unit, register, 1, deadline.Token),
            ReplyTimeout(request), cancellationToken);
        return reply switch
        {
            null => (new(station, StationStatus.NoReply, failure!), false),
            { FramingError: { } error } => (new(station, StationStatus.NoReply, error), false),
            _ when reply.Unit != unit => (new(station, StationStatus.NoReply, $"Reply carries unit {reply.Unit}, expected {unit}"), false),
            { ExceptionCode: { } code } when GatewayExceptions.Contains(code) =>
                (new(station, StationStatus.Refused, $"Gateway exception 0x{code:X2}: no station at this unit id"), true),
            { ExceptionCode: { } code } => (new(station, StationStatus.Answered, $"Modbus exception 0x{code:X2} from the station"), true),
            _ => (new(station, StationStatus.Answered, "FC03 answered", $"HR[{register}]={reply.Registers![0]}"), true)
        };
    }

    private async IAsyncEnumerable<StationResult> SweepS7Async(
        string host, StationSweepRequest request, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var anyConnected = false;
        for (var slot = request.FirstStation; slot <= request.LastStation; slot++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var station = $"rack {request.S7Rack} slot {slot}";
            // A fresh connection per TSAP: a CPU drops the link after refusing one, and an
            // accepted one holds a CPU connection slot until this connection is disposed.
            using var connection = new TcpProbeConnection(host, s7Port, ConnectTimeout(request));
            if (!await connection.TryOpenAsync(cancellationToken))
            {
                yield return anyConnected
                    ? new(station, StationStatus.NoReply, $"TCP connect to {host}:{s7Port} failed")
                    : throw Unreachable(host, s7Port, ConnectTimeout(request));
                continue;
            }

            anyConnected = true;
            yield return await ProbeS7SlotAsync(connection.Stream, station, SiemensS7Probe.Tsap(request.S7Rack, slot), request, cancellationToken);
        }
    }

    private static async Task<StationResult> ProbeS7SlotAsync(
        Stream stream, string station, ushort tsap, StationSweepRequest request, CancellationToken cancellationToken)
    {
        // One deadline for connect and setup, so the worst case stays connect + reply per slot.
        var timeoutMs = ReplyTimeout(request);
        using var deadline = Deadline(timeoutMs, cancellationToken);
        var (connected, connectFailure) = await TryExchangeAsync(
            () => SiemensS7Probe.TryConnectCotpAsync(stream, tsap, deadline.Token), timeoutMs, cancellationToken);
        if (connectFailure is not null)
        {
            return new(station, StationStatus.NoReply, connectFailure);
        }

        if (!connected)
        {
            return new(station, StationStatus.Refused, $"COTP connect refused for TSAP {tsap:X4}");
        }

        // From here the TSAP was accepted, so any failure is ACCEPTED: typically an MPI
        // gateway with no PLC at this address.
        var (result, setupFailure) = await TryExchangeAsync(
            () => SiemensS7Probe.SetupAndIdentifyAsync(stream, tsap, deadline.Token), timeoutMs, cancellationToken);
        return result switch
        {
            null => new(station, StationStatus.Accepted, $"COTP accepted TSAP {tsap:X4}, then S7 setup failed: {setupFailure}"),
            { IsConfirmed: false } => new(station, StationStatus.Accepted, $"COTP accepted TSAP {tsap:X4}; {result.Detail}"),
            _ => new(station, StationStatus.Answered, result.Detail, result.Signals.FirstOrDefault()?.Value, tsap)
        };
    }

    private static CancellationTokenSource Deadline(int timeoutMs, CancellationToken cancellationToken)
    {
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeoutMs);
        return deadline;
    }

    /// <summary>
    /// Runs one exchange bounded by a deadline token. A deadline expiry or I/O error becomes
    /// a failure text; a Stop from the user (<paramref name="cancellationToken"/>) still throws.
    /// </summary>
    private static async Task<(T? Value, string? Failure)> TryExchangeAsync<T>(
        Func<Task<T>> exchange, int timeoutMs, CancellationToken cancellationToken)
    {
        try
        {
            return (await exchange(), null);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (default, $"No reply within {timeoutMs} ms");
        }
        catch (EndOfStreamException)
        {
            return (default, "Peer closed the connection");
        }
        catch (IOException ex)
        {
            return (default, ex.Message);
        }
    }
}
