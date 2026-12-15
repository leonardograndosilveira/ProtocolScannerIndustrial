# LEDGER

## 2026-12-15 — Protocol probes and signal reads; private GitHub repo

- **Repo:** git init here (the parent `Al.IoT.Serial` is SVN; nothing added to SVN). Private repo github.com/leonardograndosilveira/ProtocolScannerIndustrial. Baseline commit = original port-only code.
- **Finding:** the original scanner only did a TCP connect. It reported OPEN without confirming any protocol and read no signals. Profinet on 34964 could never hit, because that service is UDP and DCP is layer 2. Profinet is removed from the targets.
- **Change:** `Probes/` holds one read-only probe per protocol: Modbus FC03, GE SRTP init + %R read, S7 COTP + setup + SZL 0x0011, EtherNet/IP ListIdentity. Results are CONFIRMED or OPEN, with detail and signals. Hosts are scanned in parallel (16 at a time). Each probe has a bounded timeout (`ProbeTimeoutMs`). A bad base IP fails with context. The UI shows the probe settings and the detail and signals columns.
- **Tests:** `dotnet test tests/ProtocolScannerIndustrial.Tests` → 17 passed, 0 failed.
- **Independent checks:**
  - nmap 7.x `modbus-discover`, `s7-info` and `enip-info` all parse the fake devices: s7-info reads `6ES7 315-2EH14-0AB0` at the same offset the probe uses.
  - `SimuladorSRTP` (built from a scratch copy without `AlGeSRTPProtocol.cs`, because it needs a missing `Al.Util` assembly): wrote 111/222/-333/4444 into %R6001–6004. The service and the UI both reported GE SRTP CONFIRMED with those values.
- **Not verified:** Modbus, S7 and EtherNet/IP against real hardware or an independent server (S7Simulator's `Program.cs` is empty; pymodbus is not installed).
- **Related:** Polivinil M09 (rotovia) uses MPI serial. The scanner helps only after the IBH/Hilscher MPI gateway is installed: S7 probe at 192.168.1.15, slot = PLC MPI address 3. That slot mapping is unverified.
