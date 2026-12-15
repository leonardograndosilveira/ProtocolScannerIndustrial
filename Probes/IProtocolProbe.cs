namespace ProtocolScannerIndustrial.Probes;

/// <summary>
/// Speaks just enough of one industrial protocol over an open TCP stream to prove the
/// peer really talks it, and reads a few values. Probes must stay read-only: they run
/// against live PLCs, so no write or control service is ever sent.
/// </summary>
public interface IProtocolProbe
{
    ProtocolTarget Target { get; }

    Task<ProbeResult> ProbeAsync(Stream stream, ScanRequest request, CancellationToken cancellationToken);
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

    public static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes[..Math.Min(bytes.Length, 16)]);
}
