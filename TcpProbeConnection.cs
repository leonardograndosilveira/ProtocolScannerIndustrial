using System.Net.Sockets;
using ProtocolScannerIndustrial.Probes;

namespace ProtocolScannerIndustrial;

/// <summary>
/// One TCP connection to a host/port that a probe can reopen. S7 needs this because a
/// refused COTP connect ends the connection, and the next TSAP must use a fresh one.
/// </summary>
internal sealed class TcpProbeConnection(string host, int port, int connectTimeoutMs) : IProbeConnection, IDisposable
{
    private TcpClient? _client;

    public Stream Stream => _client?.GetStream()
        ?? throw new InvalidOperationException($"No open connection to {host}:{port}");

    public async Task<bool> TryOpenAsync(CancellationToken cancellationToken)
    {
        _client?.Dispose();
        _client = new TcpClient();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(connectTimeoutMs);
        try
        {
            await _client.ConnectAsync(host, port, linked.Token);
            return _client.Connected;
        }
        catch (SocketException)
        {
            return false; // refused or unreachable: nothing listens there
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false; // connect timeout: filtered or no host
        }
    }

    public async Task<Stream> ReopenAsync(CancellationToken cancellationToken)
    {
        if (!await TryOpenAsync(cancellationToken))
        {
            throw new IOException($"Reconnect to {host}:{port} failed within {connectTimeoutMs} ms");
        }

        return Stream;
    }

    public void Dispose() => _client?.Dispose();
}
