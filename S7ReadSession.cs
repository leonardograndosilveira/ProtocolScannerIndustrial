using System.Runtime.CompilerServices;
using ProtocolScannerIndustrial.Probes;

namespace ProtocolScannerIndustrial;

/// <summary>
/// One S7 connection used for a whole memory scan: COTP connect to the TSAP, setup, then
/// Read Var requests one at a time. Each request has its own PDU reference and a reply
/// deadline; after a timeout the session reconnects once and retries (reads are idempotent).
/// </summary>
internal sealed class S7ReadSession : IDisposable
{
    private readonly TcpProbeConnection _connection;
    private readonly string _endpoint;
    private readonly ushort _tsap;
    private readonly int _replyTimeoutMs;
    private readonly IProgress<int>? _progress;
    private ushort _nextRef;

    private S7ReadSession(string host, int port, ushort tsap, int connectTimeoutMs, int replyTimeoutMs, IProgress<int>? progress)
    {
        _progress = progress;
        _connection = new TcpProbeConnection(host, port, connectTimeoutMs);
        _endpoint = $"{host}:{port}";
        _tsap = tsap;
        _replyTimeoutMs = replyTimeoutMs;
    }

    public int PduSize { get; private set; }

    public int Requests { get; private set; }

    public static async Task<S7ReadSession> OpenAsync(
        string host, int port, ushort tsap, int connectTimeoutMs, int replyTimeoutMs, IProgress<int>? progress,
        CancellationToken cancellationToken)
    {
        var session = new S7ReadSession(host, port, tsap, connectTimeoutMs, replyTimeoutMs, progress);
        try
        {
            await session.ConnectAsync(cancellationToken);
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Reads <paramref name="items"/> in as few PDU-sized requests as fit and yields each
    /// item's result as its request returns, so a Stop or error keeps what came before.
    /// </summary>
    public async IAsyncEnumerable<(S7ReadItem Item, S7ItemResult Result)> ReadAsync(
        IReadOnlyList<S7ReadItem> items, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        foreach (var batch in S7ReadVar.Pack(items, PduSize))
        {
            var results = await ReadBatchAsync(batch, cancellationToken);
            foreach (var pair in batch.Zip(results))
            {
                yield return pair;
            }
        }
    }

    public async Task<S7ItemResult> ReadOneAsync(S7ReadItem item, CancellationToken cancellationToken) =>
        (await ReadBatchAsync([item], cancellationToken))[0];

    private async Task<IReadOnlyList<S7ItemResult>> ReadBatchAsync(List<S7ReadItem> batch, CancellationToken cancellationToken)
    {
        try
        {
            return await ExchangeAsync(batch, cancellationToken);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException && !cancellationToken.IsCancellationRequested)
        {
            // The stream position is unknown after a timeout or drop: start a clean connection once.
            await ConnectAsync(cancellationToken);
            return await ExchangeAsync(batch, cancellationToken);
        }
    }

    private async Task<IReadOnlyList<S7ItemResult>> ExchangeAsync(List<S7ReadItem> batch, CancellationToken cancellationToken)
    {
        var pduRef = ++_nextRef;
        // Not ?.Report(++Requests): a null-conditional call skips its argument, and the count with it.
        Requests++;
        _progress?.Report(Requests);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_replyTimeoutMs);
        try
        {
            var reply = await SiemensS7Probe.ExchangeTpktAsync(
                _connection.Stream, S7ReadVar.BuildRequest(batch, pduRef), deadline.Token);
            return S7ReadVar.ParseResponse(reply, pduRef, batch.Count);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"No Read Var reply from {_endpoint} within {_replyTimeoutMs} ms");
        }
    }

    private async Task ConnectAsync(CancellationToken cancellationToken)
    {
        if (!await _connection.TryOpenAsync(cancellationToken))
        {
            throw new IOException($"No TCP connection to {_endpoint}; check the IP and that port is open");
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_replyTimeoutMs);
        try
        {
            if (!await SiemensS7Probe.TryConnectCotpAsync(_connection.Stream, _tsap, deadline.Token))
            {
                throw new IOException($"{_endpoint} refused COTP connect for TSAP {_tsap:X4}");
            }

            PduSize = await SiemensS7Probe.SetupAsync(_connection.Stream, deadline.Token)
                      ?? throw new IOException($"{_endpoint} accepted TSAP {_tsap:X4} but gave no S7 setup reply");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"No COTP/S7 setup reply from {_endpoint} within {_replyTimeoutMs} ms");
        }
    }

    public void Dispose() => _connection.Dispose();
}
