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

## Station sweep

The **STATION_SWEEP** panel takes one IP and finds which station addresses answer behind it, one station at a time:

- **Modbus unit id** (port 502, units 1..247): one FC03 read per unit, for RTU slaves behind a TCP-to-RS-485 gateway. Each request has its own transaction id, and the connection is reopened after a timeout, so a late reply is never credited to the next unit.
- **S7 slot** (port 102, slots 0..31 in one rack): one TSAP per fresh connection, with no fallbacks. On MPI-to-Ethernet gateways the slot usually carries the PLC's MPI address (unverified).

| Status | Modbus | S7 |
|---|---|---|
| ANSWERED | data, or an exception from the station itself | COTP and S7 setup OK; CPU order number when readable |
| ACCEPTED | — | COTP connect accepted, S7 setup failed |
| REFUSED | gateway exception 0x0A or 0x0B | TSAP refused or connection dropped |
| NO_REPLY | nothing within the reply timeout | nothing within the reply timeout |

A device that answers every address (most plain Modbus/TCP devices ignore the unit id) is called out in the summary. Keep the reply timeout near 1000 ms on serial gateways, which wait for their own bus timeout before answering 0x0B. The panel shows the worst-case duration, and **Stop** keeps the results found so far. For a gateway on another port, start with `--StationSweep:ModbusPort=1502` or `--StationSweep:S7Port=1102`.

## S7 memory scan

Each ANSWERED S7 row in the station sweep has a **Read memory** button (S7 only; Modbus rows have none). It opens a panel that reads that CPU's memory over one connection, read-only (S7 Read Var only):

1. **Find DBs:** one byte from every DB in range, many DBs per request. "Object does not exist" replies count as absent DBs.
2. **Read:** the DBs found, plus the M, I and Q ranges, in requests sized to the negotiated PDU (240 bytes on an S7-300 lets three 64-byte reads share one request). A read past the end of a DB or area fails whole, so it is retried at halved lengths, and the panel notes "first N of M bytes readable".
3. **Read Again:** reads the same bytes once more and tags every value that changed. A value that drops to 0 is tagged too.

| Range | Standard (default) | Wide (checkbox) |
|---|---|---|
| DBs | DB1 to DB100, first 64 bytes | DB1 to DB500, first 128 bytes |
| Merkers | MB0 to MB255 | MB0 to MB1023 |
| Inputs, outputs | IB0 to IB127, QB0 to QB127 | same |

The PLC sends bytes, not types, so each row gives readings of the same bytes. I, Q and M rows are bytes with their set bits (`I0.3`). DB rows are words at even offsets (`DB1.DBW0`, as INT). A 4-byte-aligned DWORD that reads as a plausible REAL (normal, 0.001 to 10^7) becomes one `DBD` row. **Non-zero only** hides zero rows, and **Export CSV** saves every row with its raw hex. Against the test fake CPU (3 DBs) the standard ranges took 22 requests and the wide ones 65; the time per request through an MPI-to-Ethernet gateway (187.5 kbit/s) is not measured yet. Keep the reply timeout near 2000 ms there. The panel counts requests while it reads, and Stop keeps every value read so far.

## Download and run

Self-contained builds (no .NET install needed) are attached to each GitHub release. These links always download the newest release:

| Platform | Latest build |
|---|---|
| Linux x64 | [ProtocolScannerIndustrial-linux-x64.tar.gz](https://github.com/leonardograndosilveira/ProtocolScannerIndustrial/releases/latest/download/ProtocolScannerIndustrial-linux-x64.tar.gz) |
| Raspberry Pi, 64-bit OS | [ProtocolScannerIndustrial-linux-arm64.tar.gz](https://github.com/leonardograndosilveira/ProtocolScannerIndustrial/releases/latest/download/ProtocolScannerIndustrial-linux-arm64.tar.gz) |
| Raspberry Pi, 32-bit OS (armv7) | [ProtocolScannerIndustrial-linux-arm.tar.gz](https://github.com/leonardograndosilveira/ProtocolScannerIndustrial/releases/latest/download/ProtocolScannerIndustrial-linux-arm.tar.gz) |
| Windows x64 | [ProtocolScannerIndustrial-win-x64.zip](https://github.com/leonardograndosilveira/ProtocolScannerIndustrial/releases/latest/download/ProtocolScannerIndustrial-win-x64.zip) |

For a fixed version, replace `latest/download` with `download/v0.1.2` (or any other tag). Releases up to v0.1.2 also carry the older names with the version in them, e.g. `ProtocolScannerIndustrial-0.1.2-linux-arm.tar.gz`.

- **Linux:** extract the archive, then run `./ProtocolScannerIndustrial` inside the folder.
- **Windows:** extract the zip, then run `ProtocolScannerIndustrial.exe` inside the folder.
- **Raspberry Pi:** armv6 boards (Pi Zero/1) are not supported by .NET 8. The one-line install below picks the right build on x64 PCs and Pis alike, and always fetches the newest release:

```bash
A=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/;s/armv7l/arm/') && mkdir -p ~/ProtocolScannerIndustrial && curl -fL "https://github.com/leonardograndosilveira/ProtocolScannerIndustrial/releases/latest/download/ProtocolScannerIndustrial-linux-$A.tar.gz" | tar -xz -C ~/ProtocolScannerIndustrial && ~/ProtocolScannerIndustrial/ProtocolScannerIndustrial-linux-$A/ProtocolScannerIndustrial --urls http://0.0.0.0:5000 --no-browser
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
scripts/package-release.sh linux-arm
```

Builds one self-contained archive into `dist/`, for example `dist/ProtocolScannerIndustrial-linux-arm.tar.gz`. The name carries no version, so the `latest/download` links keep working. Runtimes: `linux-x64`, `linux-arm64`, `linux-arm`, `win-x64`. The ARM builds add `InvariantGlobalization=true`, so they do not need `libicu` (often missing on Raspberry Pi OS Lite).

The Windows build is kept unbundled (a folder of DLLs) on purpose. The single-file `.exe` failed to start under Wine (CoreCLR 0x8007046C), and the unbundled build was the variant that could be verified.

## CI/CD

`.github/workflows/ci-cd.yml` runs on every push to `main` and every pull request: it runs the tests, then builds all four archives. To release:

1. Set `<Version>` in `ProtocolScannerIndustrial.csproj` (e.g. `0.1.3`) and merge to `main`. The download links and the one-line install point at `latest` and need no change.
2. Tag that commit and push the tag: `git tag v0.1.3 && git push origin v0.1.3`.

The tag run checks that the tag matches `<Version>`, then publishes the GitHub release with the four archives, `SHA256SUMS.txt` and the install one-liner in the notes.

## Test

```bash
dotnet test tests/ProtocolScannerIndustrial.Tests
```

The tests start in-process fake devices on loopback. They also cover a wrong service on the port (HTTP), a silent peer (timeout) and a closed port. The S7 and EtherNet/IP fakes were checked against nmap's `s7-info` and `enip-info` scripts. For Modbus, `modbus-discover` checked only the MBAP framing (with FC17); the FC03 read is checked against the project's own fake alone. The SRTP probe was checked against the `SimuladorSRTP` simulator; see `LEDGER.md`.

Frame sources: SRTP from `Al.Ge.SRTP/uGESRTP.cs` (`msg_init`, `msg_base`), S7 and EtherNet/IP from nmap's `s7-info.nse` and `enip-info.nse`.

## License

MIT, see `LICENSE`.
