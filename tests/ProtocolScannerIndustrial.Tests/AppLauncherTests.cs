using Xunit;

namespace ProtocolScannerIndustrial.Tests;

public sealed class AppLauncherTests
{
    [Theory]
    [InlineData(null, "http://localhost:5000")]
    [InlineData("", "http://localhost:5000")]
    [InlineData("http://0.0.0.0:8080", "http://localhost:8080")]
    [InlineData("http://*:8080;https://*:8443", "http://localhost:8080")]
    [InlineData("http://+:80", "http://localhost:80")]
    [InlineData("http://[::]:9000", "http://localhost:9000")]
    [InlineData("http://192.168.1.50:5000", "http://192.168.1.50:5000")]
    public void Browser_url_uses_the_first_configured_url_with_wildcards_as_localhost(string? urls, string expected)
    {
        Assert.Equal(expected, AppLauncher.BrowserUrl(urls));
    }
}
