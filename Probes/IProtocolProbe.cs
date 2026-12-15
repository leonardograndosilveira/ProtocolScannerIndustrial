namespace ProtocolScannerIndustrial.Probes;

/// <summary>
/// Speaks just enough of one industrial protocol over an open TCP stream to prove the
/// peer really talks it, and reads a few values. Probes must stay read-only: they run
/// against live PLCs, so no write or control service is ever sent.
/// </summary>
public interface IProtocolProbe
{
    ProtocolTarget Target { get; }

    Task<ProbeResult> ProbeAsync(IProbeConnection connection, ScanRequest request, CancellationToken cancellationToken);
}

/// <summary>An open TCP connection that a probe may reopen, e.g. to retry another S7 TSAP.</summary>
public interface IProbeConnection
{
    Stream Stream { get; }

    Task<Stream> ReopenAsync(CancellationToken cancellationToken);
}

public sealed record SignalReading(string Address, string Value);

public sealed record ProbeResult(bool IsConfirmed, string Detail, IReadOnlyList<SignalReading> Signals)
{
    public static ProbeResult Confirmed(string detail, IReadOnlyList<SignalReading>? signals = null) =>
        new(true, detail, signals ?? []);

    public static ProbeResult Unconfirmed(string detail) => new(false, detail, []);
}

internal static class ProbeIo
{
    public static async Task<byte[]> ReadExactAsync(Stream stream, int length, CancellationToken cancellationToken)
    {
        var buffer = new byte[length];
        await stream.ReadExactlyAsync(buffer, cancellationToken);
        return buffer;
    }

    public static async Task<byte[]> ExchangeAsync(
        Stream stream, byte[] request, int responseLength, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(request, cancellationToken);
        return await ReadExactAsync(stream, responseLength, cancellationToken);
    }

    /// <summary>
    /// Runs a read that follows a successful handshake. The protocol is already confirmed
    /// then, so a timeout or dropped connection becomes a failure note instead of
    /// downgrading the finding to OPEN (protected CPUs and gateways often do this).
    /// </summary>
    public static async Task<(T? Value, string? Failure)> TryAfterHandshakeAsync<T>(Func<Task<T>> read)
        where T : class
    {
        try
        {
            return (await read(), null);
        }
        catch (OperationCanceledException)
        {
            return (null, "no reply before the probe timeout");
        }
        catch (EndOfStreamException)
        {
            return (null, "peer closed the connection");
        }
        catch (IOException ex)
        {
            return (null, ex.Message);
        }
    }

    public static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes[..Math.Min(bytes.Length, 16)]);
}
