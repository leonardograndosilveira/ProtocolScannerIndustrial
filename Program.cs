using ProtocolScannerIndustrial;
using ProtocolScannerIndustrial.Probes;

var builder = WebApplication.CreateBuilder(args);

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

app.Run();
