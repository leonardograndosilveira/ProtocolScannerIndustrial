using System.Net;
using System.Net.Sockets;

namespace ProtocolScannerIndustrial.Tests;

/// <summary>Loopback TCP listener that hands every accepted connection to a handler.</summary>
public sealed class FakeTcpServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _acceptLoop;

    public FakeTcpServer(Func<Stream, CancellationToken, Task> handler, int port = 0)
    {
        _listener = new TcpListener(IPAddress.Loopback, port);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = AcceptLoopAsync(handler);
    }

    public int Port { get; }

    private async Task AcceptLoopAsync(Func<Stream, CancellationToken, Task> handler)
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            _ = ServeAsync(client, handler);
        }
    }

    private async Task ServeAsync(TcpClient client, Func<Stream, CancellationToken, Task> handler)
    {
        using (client)
        {
            try
            {
                await handler(client.GetStream(), _stop.Token);
            }
            catch (Exception ex) when (ex is IOException or EndOfStreamException or OperationCanceledException)
            {
                // The probe closed its side or the test ended; nothing to serve.
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _acceptLoop;
        _stop.Dispose();
    }
}
