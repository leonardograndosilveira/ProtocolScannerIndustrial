# LEDGER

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
