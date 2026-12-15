# ProtocolScannerIndustrial

A Blazor Server app that sweeps an IPv4 /24 range and, on every open port, speaks just enough of the protocol to confirm it and read a few values. All probes are **read-only**: they never send write or control services.

| Protocol | Port | Probe | Signals read |
|---|---|---|---|
| Modbus/TCP | 502 | FC03 Read Holding Registers | `HR[n]` values (unit id, start address configurable) |
| GE SRTP | 18245 | 56-byte init handshake, then one READ_SYS_MEMORY per word | `%Rn` words (max 6) |
| Siemens S7 | 102 | COTP connect, S7 Setup Communication, SZL 0x0011 | CPU order number. Tries the rack/slot set in the UI, then TSAPs 0102, 0101, 0100, 0103, 0200, each on a new connection |
| EtherNet/IP | 44818 | ListIdentity | product name, vendor, device type, product code, revision, serial |

Status per finding:

- **CONFIRMED**: the peer answered the protocol correctly. A Modbus exception reply also counts. If the handshake passes but the value read fails, the finding stays CONFIRMED and the detail says why.
- **OPEN**: the port accepted the connection, but the protocol was not confirmed. The detail column says why (timeout, wrong framing, or the peer closed the connection).

Profinet is not scanned. Its PNIO-CM endpoint (34964) is UDP and DCP is layer 2, so a TCP connect cannot confirm it. Serial links (MPI, RS-485, Modbus RTU) need an Ethernet gateway first.

## Download and run

Self-contained builds (no .NET install needed) are attached to each GitHub release.

- **Linux x64:** extract `ProtocolScannerIndustrial-<version>-linux-x64.tar.gz`, then run `./ProtocolScannerIndustrial` inside the folder.
- **Windows x64:** extract `ProtocolScannerIndustrial-<version>-win-x64.zip`, then run `ProtocolScannerIndustrial.exe` inside the folder.
- **Raspberry Pi / ARM Linux:** use `linux-arm64` (64-bit OS) or `linux-arm` (32-bit, armv7). armv6 boards (Pi Zero/1) are not supported by .NET 8. The one-line install below picks the right build on x64 PCs and Pis alike:

```bash
A=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/;s/armv7l/arm/') && mkdir -p ~/ProtocolScannerIndustrial && curl -fL "https://github.com/leonardograndosilveira/ProtocolScannerIndustrial/releases/download/v0.1.1/ProtocolScannerIndustrial-0.1.1-linux-$A.tar.gz" | tar -xz -C ~/ProtocolScannerIndustrial && ~/ProtocolScannerIndustrial/ProtocolScannerIndustrial-linux-$A/ProtocolScannerIndustrial --urls http://0.0.0.0:5000 --no-browser
```

On start it prints its address and opens your default browser at http://localhost:5000.

- It has no window of its own: closing the browser leaves it running. Stop it with Ctrl+C in its terminal, or end the process.
- Starting it again while it is running just opens the running copy.
- `--urls` sets another address or port, e.g. `--urls http://0.0.0.0:8080` to reach it from another PC.
- `--no-browser` skips opening the browser, for headless use.

The machine must be on the PLC's network.

## Run from source

```bash
dotnet run --urls http://127.0.0.1:5288
```

## Build the release archives

```bash
dotnet publish ProtocolScannerIndustrial.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o dist/ProtocolScannerIndustrial-linux-x64
```

```bash
dotnet publish ProtocolScannerIndustrial.csproj -c Release -r win-x64 --self-contained true -p:DebugType=none -o dist/ProtocolScannerIndustrial-win-x64
```

For `linux-arm64` and `linux-arm`, use the Linux command with that runtime and add `-p:InvariantGlobalization=true`, so the build does not need `libicu` (often missing on Raspberry Pi OS Lite).

The Windows build is kept unbundled (a folder of DLLs) on purpose. The single-file `.exe` failed to start under Wine (CoreCLR 0x8007046C), and the unbundled build was the variant that could be verified.

## Test

```bash
dotnet test tests/ProtocolScannerIndustrial.Tests
```

The tests start in-process fake devices on loopback. They also cover a wrong service on the port (HTTP), a silent peer (timeout) and a closed port. The S7 and EtherNet/IP fakes were checked against nmap's `s7-info` and `enip-info` scripts. For Modbus, `modbus-discover` checked only the MBAP framing (with FC17); the FC03 read is checked against the project's own fake alone. The SRTP probe was checked against the `SimuladorSRTP` simulator; see `LEDGER.md`.

Frame sources: SRTP from `Al.Ge.SRTP/uGESRTP.cs` (`msg_init`, `msg_base`), S7 and EtherNet/IP from nmap's `s7-info.nse` and `enip-info.nse`.

## License

MIT, see `LICENSE`.
