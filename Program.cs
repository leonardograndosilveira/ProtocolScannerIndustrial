using ProtocolScannerIndustrial;
using ProtocolScannerIndustrial.Probes;

var openBrowser = !args.Contains(AppLauncher.NoBrowserFlag);
// A packaged build keeps wwwroot next to the executable; pin the content root there so
// launching from another folder (file manager, shortcut) still finds it.
var packagedRoot = Directory.Exists(Path.Combine(AppContext.BaseDirectory, "wwwroot")) ? AppContext.BaseDirectory : null;
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args.Where(a => a != AppLauncher.NoBrowserFlag).ToArray(),
    ContentRootPath = packagedRoot
});

builder.Services.AddRazorPages();
builder.Services.AddServerSideBlazor();
builder.Services.AddMvc();

builder.Logging.ClearProviders();
builder.Logging.AddConfiguration(builder.Configuration.GetSection("Logging"));
builder.Logging.AddConsole();

// Profinet (34964) is not probed: its PNIO-CM endpoint is UDP and DCP is layer 2,
// so a TCP connect can never confirm it.
builder.Services.AddSingleton<IProtocolProbe>(new ModbusTcpProbe());
builder.Services.AddSingleton<IProtocolProbe>(new GeSrtpProbe());
builder.Services.AddSingleton<IProtocolProbe>(new SiemensS7Probe());
builder.Services.AddSingleton<IProtocolProbe>(new EtherNetIpProbe());
builder.Services.AddSingleton<ProtocolScanService>();
// Overridable (--StationSweep:ModbusPort=1502) for gateways on other ports, and for local
// testing: binding 502/102 needs root.
builder.Services.AddSingleton(new StationSweepService(
    builder.Configuration.GetValue("StationSweep:ModbusPort", 502),
    builder.Configuration.GetValue("StationSweep:S7Port", 102)));
builder.Services.AddSingleton(new S7MemoryScanService(builder.Configuration.GetValue("StationSweep:S7Port", 102)));

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseStaticFiles();
app.UseRouting();

app.MapBlazorHub();
app.MapRazorPages();
app.MapFallbackToPage("/_Host");

var browserUrl = AppLauncher.BrowserUrl(app.Configuration["urls"]);
try
{
    await app.StartAsync();
}
catch (IOException ex) when (ex.InnerException is Microsoft.AspNetCore.Connections.AddressInUseException)
{
    // Usually a second double-click: the first instance is still running there.
    Console.WriteLine($"{browserUrl} is already in use, most likely by a running ProtocolScannerIndustrial. Opening it.");
    if (openBrowser && AppLauncher.HasDesktop())
    {
        AppLauncher.OpenBrowser(browserUrl);
    }

    return;
}

Console.WriteLine($"ProtocolScannerIndustrial is running at {browserUrl} (Ctrl+C to stop).");
if (openBrowser && AppLauncher.HasDesktop())
{
    AppLauncher.OpenBrowser(browserUrl);
}

await app.WaitForShutdownAsync();
