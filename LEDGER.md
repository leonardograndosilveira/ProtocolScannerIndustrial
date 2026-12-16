# LEDGER

## 2026-12-16 — S7 memory scan from the station sweep

- **What:** a **Read memory** button on ANSWERED S7 sweep rows opens `Shared/S7MemoryScanPanel.razor`. Scope agreed with the owner on a mockup: a value list (address, hex, INT, REAL or bits), Read Again for changed values, standard ranges with a Wide checkbox, and CSV export.
- **Protocol:** `Probes/S7ReadVar.cs` builds and parses Read Var (0x04) only. The layout and return codes (0xFF ok, 0x0A object does not exist, 0x05 invalid address, 0x03 access not allowed), bit-length transport sizes and fill bytes were checked against Wireshark's `epan/dissectors/packet-s7comm.c/.h` (master). Requests are packed so that both job and reply fit the negotiated PDU (three 64-byte items per request at PDU 240).
- **Scan:** `S7MemoryScanService` runs two passes. Pass 1 probes one byte per DB; pass 2 reads the DBs found plus M, I and Q. An item that gets 0x05 is retried at halved lengths for its readable prefix. `S7ReadSession` keeps one connection, gives each request its own PDU reference (checked in the reply), and reconnects and retries once after a timeout. Stop or a mid-scan error returns what was read, with a note. `SiemensS7Probe` now exposes `SetupAsync` (negotiated PDU) and `ExchangeTpktAsync`.
- **Report:** `S7MemoryReport` is a pure rule: I/Q/M per byte with bits, DB words at even offsets, and a plausible-REAL DWORD as one DBD row. Changes are compared on raw bytes.
- **Review fixes before the PR:** results are handled per request (pass 1 and 2), so Stop or a CPU that stops answering keeps every value read. DB chunks are multiples of 4 and DBD alignment uses the DB address, so a REAL at DBD220 is no longer split once Bytes per DB exceeds 222. After an area ends (0x05), its later chunks are skipped with one note instead of a search each. The panel counts requests live (`IProgress<int>`). A `?.Report(++Requests)` that dropped the count without a progress callback was fixed and is now asserted against the fake's own tally. Version 0.1.3.
- **Verified:** `dotnet test` → 80 passed, 0 failed (28 new). The 4 review-fix tests fail on the pre-fix source and pass now. Against the fake layout (3 DBs), the standard scan takes 22 requests and the wide one 65 (86 before the skip). `FakeS7Plc` enforces the PDU for job and reply, DB and area lengths, fill bytes, and 0x03/0x0A/0x05; any other S7 function is a violation, which proves the scan read-only. In the browser at :5077, a scratch Python S7-300 on :10102 (TSAP 0103 only) was found by the sweep (1 answered, 5 refused). Read memory gave 3 of 100 DBs, 7 rows and short-DB notes in 22 requests. Read Again tagged the changing word, and the Wide checkbox set DB1–500/128 B/M0–1023. The browser run predates the review fixes.
- **Not verified:** a real CPU or MPI gateway (request time through the gateway is unknown), and tshark/snap7 cross-checks (not installed; the framing was checked against the dissector source only).

## 2026-12-16 — Latest download links; v0.1.2 released by CD

- **v0.1.2 release:** published by the tag run (test, 4 package jobs, release: all success) and marked Latest. An anonymous download of the `linux-arm` archive passes `sha256sum -c` and extracts an ELF 32-bit ARM binary.
- **Latest links:** archives are now named without the version (`ProtocolScannerIndustrial-linux-arm.tar.gz`), so `releases/latest/download/<name>` always serves the newest release, and `releases/download/vX.Y.Z/<name>` serves a fixed one. `scripts/package-release.sh` and the workflow use these names. The README has a latest-link table, and its one-liner points at latest, so releases no longer need a README edit.
- **v0.1.2 backfill:** version-less copies of its four archives (byte-identical) were uploaded beside the versioned ones. `SHA256SUMS.txt` now lists all eight.
- **Verified:** all four `latest/download` links return 200 (x64 gave one transient 504, then 200). The one-liner URLs for x86_64, aarch64 and armv7l give 200. The arm archive downloaded through latest passes `sha256sum -c`. The script locally outputs `dist/ProtocolScannerIndustrial-linux-arm.tar.gz`, and the notes step for a v0.1.3 tag renders the version-less link.

## 2026-12-16 — CI/CD with GitHub Actions; version 0.1.2

- **CI:** `.github/workflows/ci-cd.yml` runs on every push to `main` and every PR. It runs `dotnet test` (Release), then builds all four archives in a matrix (linux-x64, linux-arm64, linux-arm, win-x64), kept as artifacts for 7 days.
- **CD:** pushing tag `vX.Y.Z` checks that it matches `<Version>` in the csproj. It then publishes the GitHub release with the archives, `SHA256SUMS.txt` and the install one-liner in the notes (plus generated notes).
- **First CI run failed:** `ubuntu-latest` ships .NET 10, and its `dotnet test` rejects VSTest mode (the xunit.v3 project), even with `setup-dotnet` 8.0.x installed. Fixed with `global.json` (SDK 8.0.100, `rollForward: latestFeature`), which resolves to 8.0.416 locally. The Node 20 deprecation warning is fixed by moving to checkout@v7, setup-dotnet@v6, upload-artifact@v7 and download-artifact@v8 (each `node24`, inputs checked).
- **One build path:** `scripts/package-release.sh <rid>` holds the publish flags for CI and manual builds. The README's per-RID commands were replaced by it. `dist/**` is excluded from the web project's globs, so published copies are not globbed back in.
- **Version:** 0.1.2 in the csproj; README one-liner points at v0.1.2.
- **Verified locally:** the script builds `linux-arm` (ELF 32-bit ARM EABI5) and `win-x64` (folder zip with `.exe`, `wwwroot`, `appsettings.json`, same layout as v0.1.1). An unknown RID exits 2 with the expected list. The workflow YAML parses, and the release-notes step, run locally with `gh` stubbed, renders the one-liner. `dotnet test -c Release` → 52 passed, 0 failed.

## 2026-12-16 — Station sweep: Modbus unit ids and S7 slots behind one IP

- **What:** new `StationSweepService` and `Shared/StationSweepPanel.razor`. For one IP the sweep tries Modbus unit ids (FC03) or S7 slots in one rack, sequentially and read-only. Results stream into the table as ANSWERED / ACCEPTED / REFUSED / NO_REPLY, and Stop keeps partial results. Scope chosen by the owner over a register memory map.
- **Classification fixes (advisor review):** the "ignores the station address" callout also needs identical values, so a healthy bus is not flagged. Any S7 failure after the COTP accept (bad setup reply, silence, hang-up) is ACCEPTED, not NO_REPLY, since an MPI gateway with no PLC at that address behaves this way. Connect and setup share one deadline.
- **Ports:** `--StationSweep:ModbusPort` / `--StationSweep:S7Port` override 502/102.
- **Probe refactor:** `SiemensS7Probe.TryTsapAsync` tries one TSAP with no fallbacks (the scan's fallback list would make every swept slot look answered). `ModbusTcpProbe.ReadHoldingRegistersAsync` takes a transaction id and returns the exception code and the reply's unit. The scan stays lenient on the unit echo; the sweep enforces it and reconnects after a timeout.
- **Verified:** `dotnet test tests/ProtocolScannerIndustrial.Tests` → 52 passed, 0 failed (32 before, 20 new). The new fakes are a Modbus gateway (0x0B, silent and late units) and S7 peers that accept COTP and then fail. In the built-in browser, the app ran with the sweep pointed at a scratch Python gateway on :15020. Rows streamed live: units 1 and 3 ANSWERED (HR[0]=100/300), unit 2 REFUSED (0x0B), units 4+ NO_REPLY. Stop kept 9 rows. S7 mode shows slots 0..31 and the closed-port error for 127.0.0.1:102.
- **Not verified:** a real gateway or CPU, and the S7 sweep against a live peer in the browser. No release cut: the Pi still runs v0.1.1 without the sweep.

## 2026-12-16 — linux-arm (32-bit) rebuilt and replaced on v0.1.1

- **Build:** `linux-arm` rebuilt from HEAD 64fefa0 with the README flags plus `InvariantGlobalization=true`. Since tag v0.1.1 the only code change is a comment in `Probes/SiemensS7Probe.cs`, so the asset keeps the 0.1.1 name and the README one-liner still works. `file` gives ELF 32-bit ARM EABI5, armhf loader; archive 38.3 MB, same layout as before.
- **Release:** uploaded with `gh release upload --clobber`. `SHA256SUMS.txt` changes only on the arm line, from `be47b291…` to `be6452a8…`. The old archive is backed up in this session's scratchpad.
- **Verified:** the asset downloaded back from the release passes `sha256sum -c`.
- **Not verified:** running on an ARM board (this host has no qemu/binfmt).
- **Repo:** added `dist/` to `.gitignore`, since the README publishes there.

## 2026-12-15 — Install one-liner: map x86_64 too

- **Bug:** run on an x64 Ubuntu PC, the one-liner fetched `linux-x86_64.tar.gz` and got 404, because `uname -m` x86_64 was not mapped.
- **Fix:** added `s/x86_64/x64/` to the sed. The README and v0.1.1 release notes are updated.
- **Verified:** `curl -sIL` on the release URL gives 200 for x86_64→x64, aarch64→arm64 and armv7l→arm.

## 2026-12-15 — Raspberry Pi (ARM) builds added to v0.1.1

- **Why:** v0.1.1 shipped x64 only, so it can't run on a Pi. Built `linux-arm64` and `linux-arm` from tag v0.1.1 (temporary worktree, now removed), as self-contained single files with `InvariantGlobalization=true` so `libicu` is not needed.
- **Release:** uploaded to v0.1.1 with the owner's go. `SHA256SUMS.txt` now covers all 4 archives, and the release notes include the one-line SSH install command.
- **Verified:** an anonymous download of the arm64 asset from the public URL matches its SHA-256 and extracts an executable aarch64 binary. The `uname -m` mapping gives aarch64→arm64 and armv7l→arm.
- **Not verified:** running on ARM (no qemu/binfmt on this host), and the 32-bit `arm` build.

## 2026-12-15 — Repo made public: MIT license, customer data scrubbed

- **Audit:** tracked files, every commit, commit messages, tags and release notes were checked. No secrets or keys found.
- **Customer data found:** client, machine and gateway IP references in `LEDGER.md` and an S7 probe comment, plus one commit message. They are scrubbed from HEAD and replaced with a generic "MPI-to-Ethernet gateway".
- **Still in history:** older commits and both release tags still contain them. Removing that needs a history rewrite and force-push (pending the owner's decision).
- **Not in the binaries:** release notes and archives are clean, since comments and LEDGER do not ship.
- **License:** MIT (`LICENSE`).

## 2026-12-15 — v0.1.1: packaged app now shows that it is running

- **Report:** "Linux build not running". The downloaded v0.1.0 was running: pid listening on localhost:5000 and serving 200. It just gave no sign of it, being a headless web server that never opened a browser.
- **Bugs found while reproducing:**
  - A second launch died on "address already in use" with nothing visible.
  - Started from another folder (`~`), v0.1.0 hung and never served. The content root became `~`, and .NET set up recursive file watching of the home tree.
- **Fix (`AppLauncher.cs`, `Program.cs`):**
  - Content root is pinned to the executable's folder when `wwwroot` is next to it.
  - On start it prints the URL and opens the default browser. Skipped with `--no-browser`, or on Linux when there is no DISPLAY/WAYLAND_DISPLAY.
  - If the port is busy, it opens the running copy and exits 0.
- **Verified:**
  - `dotnet test tests/ProtocolScannerIndustrial.Tests` → 32 passed, 0 failed.
  - 0.1.1 Linux started from `~` serves the CSS in 1 s. The second launch prints the friendly message, exit 0. xdg-open ran without error.
  - 0.1.1 Windows under Wine, started from another folder: content root is the exe folder, CSS 200.
- **Release:** v0.1.1 on GitHub. Kestrel still logs its own bind-failure stack trace above the friendly message.

## 2026-12-15 — Rack field in UI; v0.1.0 release (Linux + Windows)

- **UI:** S7 rack and slot are now a pair. Connect and probe timeouts share one field so the grid stays at 8 items. New test: rack 1, slot 2 gives TSAP 0122. `dotnet test tests/ProtocolScannerIndustrial.Tests` → 25 passed, 0 failed.
- **Release v0.1.0:** self-contained builds, version 0.1.0 set in the csproj.
  - `linux-x64` is a single file (`.tar.gz`, 39.2 MB).
  - `win-x64` is unbundled (`.zip`, 43.4 MB).
  - `SHA256SUMS.txt` is attached.
- **Verified:**
  - Linux build, run as Production: page and `_framework/blazor.server.js` return 200. A UI scan against SimuladorSRTP gave GE SRTP CONFIRMED.
  - Windows unbundled build under Wine: same result, 1 protocol hit.
- **Gotchas:**
  - The Windows single-file `.exe` fails under Wine with CoreCLR 0x8007046C (mapped alignment). It probably works on real Windows, but that is unverified, so the unbundled build ships instead.
  - The first Wine run created a default `~/.wine` prefix.
  - Native Windows is not tested.

## 2026-12-15 — S7 TSAP fallback

- **Change:** the S7 probe tries the requested rack/slot first, then TSAPs 0102, 0101, 0100, 0103 and 0200. Each attempt opens a new connection, through `IProbeConnection.ReopenAsync` (`TcpProbeConnection.cs`). The detail names the TSAP that answered, e.g. `TSAP 0103: rack 0, slot 3`.
- **Why:** behind an MPI-to-Ethernet gateway, a PLC at MPI address 3 probably maps to slot 3 (unverified). With the fallback, a scan at the default slot 2 still finds it.
- **Tests:** `dotnet test tests/ProtocolScannerIndustrial.Tests` → 24 passed, 0 failed. New cases:
  - Requested slot is tried first.
  - Slot 3 is found after slot 2 gets a disconnect reply.
  - Fallback still works when the CPU hangs up instead of refusing.
  - When every TSAP is refused, the result is OPEN and lists all TSAPs tried.
- **Limit:** fallbacks are rack 0 only; rack is still not in the UI.

## 2026-12-15 — Protocol probes and signal reads; private GitHub repo

- **Repo:** git init here (the parent `Al.IoT.Serial` is SVN; nothing added to SVN). Private repo github.com/leonardograndosilveira/ProtocolScannerIndustrial. Baseline commit = original port-only code.
- **Finding:** the original scanner only did a TCP connect. It reported OPEN without confirming any protocol and read no signals. Profinet on 34964 could never hit, because that service is UDP and DCP is layer 2. Profinet is removed from the targets.
- **Change:** `Probes/` holds one read-only probe per protocol: Modbus FC03, GE SRTP init + %R read, S7 COTP + setup + SZL 0x0011, EtherNet/IP ListIdentity. Results are CONFIRMED or OPEN, with detail and signals. Hosts are scanned in parallel (16 at a time). Each probe has a bounded timeout (`ProbeTimeoutMs`). A bad base IP fails with context. The UI shows the probe settings and the detail and signals columns.
- **Tests:** `dotnet test tests/ProtocolScannerIndustrial.Tests` → 20 passed, 0 failed.
- **Follow-up fixes:**
  - SRTP reads one word per request, because uGESRTP.cs only proves 1–2 words inline at offset 44.
  - A Modbus MBAP reply with length < 3 is now OPEN instead of crashing the scan.
  - S7 and SRTP stay CONFIRMED when the read after the handshake times out or the connection drops.
- **Independent checks:**
  - nmap `s7-info` and `enip-info` parse the S7 and EtherNet/IP fakes: s7-info reads `6ES7 315-2EH14-0AB0` at the same offset the probe uses.
  - `modbus-discover` only exercised the Modbus fake's MBAP framing (FC17). The FC03 read is checked against the project's own fake alone.
  - `SimuladorSRTP` (built from a scratch copy without `AlGeSRTPProtocol.cs`, because it needs a missing `Al.Util` assembly): wrote 111/222/-333/4444 into %R6001–6004. The service and the UI both reported GE SRTP CONFIRMED with those values.
- **Not verified:** Modbus, S7 and EtherNet/IP against real hardware or an independent server (S7Simulator's `Program.cs` is empty; pymodbus is not installed).
- **Related:** PLCs on MPI serial are reachable only through an MPI-to-Ethernet gateway; scan the gateway's IP with the S7 probe, slot = PLC MPI address (unverified).
