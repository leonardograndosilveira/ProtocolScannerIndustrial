using System.Net.Sockets;

namespace ProtocolScannerIndustrial;

public sealed class ProtocolScanService
{
    private static readonly IReadOnlyList<ProtocolTarget> Targets =
    [
        new ProtocolTarget
        {
            Name = "Modbus/TCP",
            Port = 502,
            Tag = "MODBUS",
            Description = "Industrial register protocol over TCP"
        },
        new ProtocolTarget
        {
            Name = "GE SRTP",
            Port = 18245,
            Tag = "SRTP",
            Description = "GE Fanuc SRTP endpoint"
        },
        new ProtocolTarget
        {
            Name = "Siemens S7",
            Port = 102,
            Tag = "S7",
            Description = "S7comm over ISO-on-TCP"
        },
        new ProtocolTarget
        {
            Name = "Profinet DCP/RPC",
            Port = 34964,
            Tag = "PROFINET",
            Description = "Profinet diagnostics and management"
        },
        new ProtocolTarget
        {
            Name = "TCP/IP Generic",
            Port = 44818,
            Tag = "TCP/IP",
            Description = "EtherNet/IP common industrial endpoint"
        }
    ];

    public IReadOnlyList<ProtocolTarget> GetTargets() => Targets;

    public async Task<ScanSummary> ScanAsync(ScanRequest request, CancellationToken cancellationToken = default)
    {
        var safeStart = Math.Clamp(request.StartHost, 1, 254);
        var safeEnd = Math.Clamp(request.EndHost, safeStart, 254);
        var timeout = Math.Clamp(request.ConnectTimeoutMs, 100, 3000);

        var started = DateTime.UtcNow;
        var hostResults = new List<HostScanResult>();

        for (var host = safeStart; host <= safeEnd; host++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var ip = $"{request.BaseIp}.{host}";
            var hostFindings = new List<ScanFinding>();
            var reachable = false;

            foreach (var target in Targets)
            {
                var isOpen = await TryConnectAsync(ip, target.Port, timeout, cancellationToken);
                if (isOpen)
                {
                    reachable = true;
                    hostFindings.Add(new ScanFinding
                    {
                        Timestamp = DateTime.Now.ToString("HH:mm:ss.ff"),
                        IpAddress = ip,
                        Protocol = target.Name,
                        Port = target.Port,
                        Status = "OPEN",
                        Detail = target.Description
                    });
                }
            }

            hostResults.Add(new HostScanResult
            {
                IpAddress = ip,
                IsReachable = reachable,
                Findings = hostFindings
            });
        }

        var flat = hostResults.SelectMany(h => h.Findings).ToList();
        var finished = DateTime.UtcNow;

        return new ScanSummary
        {
            StartedAtUtc = started,
            FinishedAtUtc = finished,
            HostsScanned = hostResults.Count,
            HostsReachable = hostResults.Count(h => h.IsReachable),
            ProtocolHits = flat.Count,
            HostResults = hostResults,
            FlatFindings = flat
        };
    }

    private static async Task<bool> TryConnectAsync(string ip, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        try
        {
            using var client = new TcpClient();
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            linked.CancelAfter(timeoutMs);
            await client.ConnectAsync(ip, port, linked.Token);
            return client.Connected;
        }
        catch
        {
            return false;
        }
    }
}
