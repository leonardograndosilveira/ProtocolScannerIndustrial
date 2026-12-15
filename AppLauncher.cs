using System.ComponentModel;
using System.Diagnostics;

namespace ProtocolScannerIndustrial;

/// <summary>
/// Makes the packaged app visible when started by double-click: it is a headless web
/// server, so without this nothing appears and a second launch dies silently on the
/// busy port (seen with the v0.1.0 Linux build).
/// </summary>
public static class AppLauncher
{
    public const string NoBrowserFlag = "--no-browser";
    // Kestrel's default when no --urls / ASPNETCORE_URLS is given.
    private const string DefaultUrl = "http://localhost:5000";

    /// <summary>First configured URL, with wildcard hosts turned into localhost for a browser.</summary>
    public static string BrowserUrl(string? configuredUrls)
    {
        var first = (string.IsNullOrWhiteSpace(configuredUrls) ? DefaultUrl : configuredUrls).Split(';')[0].Trim();
        foreach (var wildcard in new[] { "0.0.0.0", "[::]", "*", "+" })
        {
            first = first.Replace($"://{wildcard}", "://localhost");
        }

        return first;
    }

    /// <summary>A desktop session exists: always on Windows/macOS, on Linux only with X11 or Wayland.</summary>
    public static bool HasDesktop() =>
        OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
        || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY"))
        || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY"));

    public static void OpenBrowser(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose();
        }
        catch (Win32Exception ex)
        {
            Console.Error.WriteLine($"Could not open a browser ({ex.Message}). Open {url} yourself.");
        }
    }
}
