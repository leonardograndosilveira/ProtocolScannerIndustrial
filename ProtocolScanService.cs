using System.Net;
using System.Net.Sockets;
using ProtocolScannerIndustrial.Probes;

namespace ProtocolScannerIndustrial;

/// <summary>
/// Connects to each host/port and lets the matching probe confirm the protocol and read
/// signals. An open port whose probe fails is still reported, as OPEN, with the reason.
/// </summary>
public sealed class ProtocolScanService(IEnumerable<IProtocolProbe> probes)
{
    // Bounded fan-out: a /24 sweep stays fast without flooding a plant network.
    private const int MaxParallelHosts = 16;

    private readonly IReadOnlyList<IProtocolProbe> _probes = probes.ToList();

    public IReadOnlyList<ProtocolTarget> GetTargets() => _probes.Select(p => p.Target).ToList();

    public async Task<ScanSummary> ScanAsync(ScanRequest request, CancellationToken cancellationToken = default)
    {
        var baseIp = ValidateBaseIp(request.BaseIp);
        var first = Math.Clamp(request.StartHost, 1, 254);
        var last = Math.Clamp(request.EndHost, first, 254);
        var connectTimeout = Math.Clamp(request.ConnectTimeoutMs, 100, 3000);
        var probeTimeout = Math.Clamp(request.ProbeTimeoutMs, 200, 10000);

        var started = DateTime.UtcNow;
        var hostResults = new HostScanResult[last - first + 1];
        var options = new ParallelOptions { MaxDegreeOfParallelism = MaxParallelHosts, CancellationToken = cancellationToken };
        await Parallel.ForEachAsync(Enumerable.Range(0, hostResults.Length), options, async (index, token) =>
            hostResults[index] = await ScanHostAsync($"{baseIp}.{first + index}", request, connectTimeout, probeTimeout, token));

        var flat = hostResults.SelectMany(h => h.Findings).ToList();
        return new ScanSummary
        {
            StartedAtUtc = started,
            FinishedAtUtc = DateTime.UtcNow,
            HostsScanned = hostResults.Length,
            HostsReachable = hostResults.Count(h => h.IsReachable),
            ProtocolHits = flat.Count(f => f.Status == ScanStatus.Confirmed),
            OpenPorts = flat.Count,
            HostResults = hostResults,
            FlatFindings = flat
        };
    }

    private static string ValidateBaseIp(string baseIp)
    {
        var trimmed = baseIp.Trim().TrimEnd('.');
        var isThreeOctets = trimmed.Split('.').Length == 3 && IPAddress.TryParse($"{trimmed}.1", out _);
        if (!isThreeOctets)
        {
            throw new ArgumentException($"Base IP '{baseIp}' is invalid, expected three octets such as 192.168.1");
        }

        return trimmed;
    }

    private async Task<HostScanResult> ScanHostAsync(
        string ip, ScanRequest request, int connectTimeout, int probeTimeout, CancellationToken cancellationToken)
    {
        var findings = new List<ScanFinding>();
        foreach (var probe in _probes)
        {
            var finding = await ProbeTargetAsync(ip, probe, request, connectTimeout, probeTimeout, cancellationToken);
            if (finding is not null)
            {
                findings.Add(finding);
            }
        }

        return new HostScanResult { IpAddress = ip, IsReachable = findings.Count > 0, Findings = findings };
    }

    private static async Task<ScanFinding?> ProbeTargetAsync(
        string ip, IProtocolProbe probe, ScanRequest request, int connectTimeout, int probeTimeout,
        CancellationToken cancellationToken)
    {
        using var client = new TcpClient();
        if (!await TryConnectAsync(client, ip, probe.Target.Port, connectTimeout, cancellationToken))
        {
            return null;
        }

        var result = await RunProbeAsync(probe, client.GetStream(), request, probeTimeout, cancellationToken);
        return new ScanFinding
        {
            Timestamp = DateTime.Now.ToString("HH:mm:ss.ff"),
            IpAddress = ip,
            Protocol = probe.Target.Name,
            Port = probe.Target.Port,
            Status = result.IsConfirmed ? ScanStatus.Confirmed : ScanStatus.Open,
            Detail = result.Detail,
            Signals = result.Signals
        };
    }

    private static async Task<bool> TryConnectAsync(
        TcpClient client, string ip, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(timeoutMs);
        try
        {
            await client.ConnectAsync(ip, port, linked.Token);
            return client.Connected;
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

    private static async Task<ProbeResult> RunProbeAsync(
        IProtocolProbe probe, Stream stream, ScanRequest request, int timeoutMs, CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(timeoutMs);
        try
        {
            return await probe.ProbeAsync(stream, request, linked.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return ProbeResult.Unconfirmed($"No {probe.Target.Tag} reply within {timeoutMs} ms");
        }
        catch (EndOfStreamException)
        {
            return ProbeResult.Unconfirmed($"Peer closed the connection before a full {probe.Target.Tag} reply");
        }
        catch (IOException ex)
        {
            return ProbeResult.Unconfirmed($"I/O error during {probe.Target.Tag} probe: {ex.Message}");
        }
    }
}
