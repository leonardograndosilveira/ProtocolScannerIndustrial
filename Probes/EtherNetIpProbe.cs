using System.Text;

namespace ProtocolScannerIndustrial.Probes;

/// <summary>
/// EtherNet/IP encapsulation ListIdentity (command 0x63). The reply carries the device
/// identity object; field offsets match nmap's enip-info.nse.
/// </summary>
public sealed class EtherNetIpProbe(int port = 44818) : IProtocolProbe
{
    private const byte ListIdentity = 0x63;
    private const byte IdentityItemType = 0x0C;
    private const int HeaderLength = 24;
    private const int ProductNameLengthOffset = 62;

    private static readonly byte[] ListIdentityRequest =
        Convert.FromHexString("63000000000000000000000000000000c1debed100000000");

    public ProtocolTarget Target { get; } = new()
    {
        Name = "EtherNet/IP",
        Port = port,
        Tag = "ENIP",
        Description = "ListIdentity of the CIP identity object"
    };

    public async Task<ProbeResult> ProbeAsync(IProbeConnection connection, ScanRequest request, CancellationToken cancellationToken)
    {
        var stream = connection.Stream;
        var header = await ProbeIo.ExchangeAsync(stream, ListIdentityRequest, HeaderLength, cancellationToken);
        var length = BitConverter.ToUInt16(header, 2);
        var status = BitConverter.ToUInt32(header, 8);
        if (header[0] != ListIdentity || header[1] != 0 || status != 0 || length > 1024)
        {
            return ProbeResult.Unconfirmed($"Not a ListIdentity reply: {ProbeIo.Hex(header)}");
        }

        byte[] reply = [.. header, .. await ProbeIo.ReadExactAsync(stream, length, cancellationToken)];
        if (reply.Length <= ProductNameLengthOffset || reply[26] != IdentityItemType)
        {
            return ProbeResult.Confirmed("ListIdentity reply without an identity item");
        }

        return ProbeResult.Confirmed("ListIdentity answered", ReadIdentity(reply));
    }

    private static List<SignalReading> ReadIdentity(byte[] reply)
    {
        var nameLength = reply[ProductNameLengthOffset];
        var available = Math.Max(0, Math.Min(nameLength, reply.Length - ProductNameLengthOffset - 1));
        return
        [
            new("Product name", Encoding.ASCII.GetString(reply, ProductNameLengthOffset + 1, available)),
            new("Vendor ID", BitConverter.ToUInt16(reply, 48).ToString()),
            new("Device type", BitConverter.ToUInt16(reply, 50).ToString()),
            new("Product code", BitConverter.ToUInt16(reply, 52).ToString()),
            new("Revision", $"{reply[54]}.{reply[55]}"),
            new("Serial", $"0x{BitConverter.ToUInt32(reply, 58):X8}")
        ];
    }
}
