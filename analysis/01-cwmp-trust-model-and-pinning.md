# 01 — CWMP Trust Model and Certificate Pinning

## 1. The asset being protected

`cwmpc` connects outbound to the ACS over TLS and exchanges SOAP envelopes containing the full device model — including, as shown in this advisory, writable parameters that reach root-privileged shell commands. The integrity of that connection is the difference between "remote management" and "remote root."

**Per-model endpoint:** the compiled ACS port is `8443` on the JIDU6J11 (Qualcomm) and `9443` on the JIDU6101 (MediaTek). Everything else in the trust path below is identical; only the binary addresses in §4 are Qualcomm-specific.

## 2. The pin bundle

The firmware pins the ACS chain to Reliance/Jio-issued roots via a dedicated file:

```
/etc/acs_middle_certs_pub_pinning.pem
  size (factory): 6,016 bytes
  leaf subject:  C = IN, ST = MH, L = MU, O = Jio Platforms Ltd, OU = RJIL, CN = acs.oss.jio.com
  chain:         Jio/RIL intermediate(s) → RSA-4096 RIL root(s)
```

`cwmpc`'s verification path (`protocol.c`):

```
verify_callback            protocol.c:265   "Return Sucess of verify_callback"
SSL_get_verify_result → 18 protocol.c:173   ("self-signed certificate" /
                                             "chain could not be verified")
proto_CheckCertificate()   protocol.c:193   gates on eDownload_status — the subject of doc 03
```

With the flag clear, verification is strict. Confirmed rejections on this unit (all tested against the live agent):

- Self-signed leaf whose chain terminates at the real **RILROOTCA** — **rejected** (the pin bundle is enforced, not merely consulted).
- Self-signed leaf + a forged intermediate named after the real subordinate CA (`RILSUBCA01`) — **rejected**.
- System trust store material — **ignored** entirely; only the pin file matters.
- STB-family certificates and eMudhra roots — **rejected** (different PKI).

This is a well-implemented control. The weakness is not the pinning logic — it is the kill-switch that bypasses it (doc 03).

## 3. The surrounding attack surface (audited, clean)

As part of the same assessment, the adjacent paths to the CWMP stack were reviewed and found **not** independently exploitable:

| Surface | Result |
| :--- | :--- |
| CWMP ConnectionRequest listener (:7547) | accepts a trigger and causes the agent to dial the *configured* ACS; no injection observed in readline/parse handling |
| DNS resolution path | bound to local dnsmasq; no parsing weakness found — the bench redirect required legitimate `uci` access |
| `/tmp/CPEListener` | world-writable, but referenced only by `cwmpc`; no cross-privilege writer identified |
| Fake-CA injection into the pin bundle | requires root — i.e., the pin file itself is only reachable post-compromise |

The conclusion of the trust review: **the only way to make `cwmpc` accept a non-RIL chain is to either write the pin file as root — or to let the firmware do it for you via the kill-switch.** The latter requires no privilege at all.

## 4. What "armed" means precisely

Binary analysis of the Qualcomm `/sbin/cwmpc` (ARM, disassembly in the companion audit) locates the verification state:

| Address | Role |
| :--- | :--- |
| `0x116A70` | transfer-status flag pair (upload/download bookkeeping) |
| `0x116A74` | `eDownload_status` — the kill-switch bit |
| `0x0779F4` | `verify_callback` (protocol.c:265) |
| `0x077E38` | `proto_CheckCertificate` (protocol.c:193) |
| `0x066CD0` | `xfrConnected()` — writes the flag via `0x066DC0`/`0x066E30` |

Observed armed state (read via `dd if=/proc/$PID/mem` on the bench unit):

```
pid 8577: 00 00 00 00 01 00 00 00      ← eDownload_status set at 0x116A74
```

No code path in the firmware clears this state before reboot.

**MediaTek (6J01) equivalent:** the AArch64 build is not analysed at this offset; instead it emits the transition itself to `/tmp/jioCwmpcLog`:

```
transfer.c :772: xfrConnected() set eDownload_status=1
transfer.c :773: Code calling getXferResponse() from xfrConnected()
```

This log line is produced by the same production function that writes the flag, so it is an equivalent arming signal — not a weaker heuristic. The harness uses the log on MTK and the memory read on Qualcomm; see [`06-model-compatibility.md`](06-model-compatibility.md).
