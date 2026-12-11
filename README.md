# JIDU6101 & JIDU6J11 — TR-069 Root Execution: Live Reproduction Repository

[![Live proof](https://img.shields.io/badge/Status-Live%20proof%20on%20hardware-brightgreen.svg)](evidence/6j01/03-root-proof.txt)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-crimson.svg)](LICENSE.md)
[![Target](https://img.shields.io/badge/Target-Jio%20IDU%206J01%20%26%206J11%20%28R3.2.6%29-blue.svg)](docs/MODEL-NOTES.md)

Research record of the TR-069/CWMP root command-execution chain on the
Jio Indoor Units. Both lineups were tested; the captures in `evidence/`
come from the 6J01 run, and the 6J11's earlier cold runs are documented in
`analysis/04` and `analysis/06`.

| Lineup | Firmware | Validation |
| :--- | :--- | :--- |
| JIDU6101 ("6J01", MediaTek MT7986a) | `ARCNJIO_JIDU6101_R3.2.6` | Full chain, live, PC-hosted fake ACS; captures in `evidence/6j01/` |
| JIDU6J11 ("6J11", Qualcomm IPQ9574) | `JIO_JIDU6J11_R3.2.6` | Full chain, live, PC-hosted fake ACS (2026-12-11, factory state); captures in `evidence/6j11/`; earlier cold runs in `analysis/04` and `analysis/06` |

Both lineups run the same `cwmpc` agent with the same two production
weaknesses. The session requirements in `findings/` come from the 6J01
delivery work; the on-device bench variant used on the 6J11 is in
`analysis/`. Unit serials and MACs are redacted from all captures.

The repository carries the formal advisory
([advisory/SECURITY-ADVISORY.md](advisory/SECURITY-ADVISORY.md)), the
source-level analysis ([analysis/](analysis/)), vendor-ready patches
([patches/](patches/)), the working reproduction
([reproduction/](reproduction/)), and the live-run evidence
([evidence/](evidence/)). In short:

> A CWMP `SetParameterValues` response from a fake ACS on the bench PC
> executed a payload as root on the device. The payload set the root
> password and dropped an attribution marker. The same session's
> `Download` RPC armed the transfer kill-switch. Root SSH then worked with
> the password the payload chose, a password that did not exist on the
> device before the CWMP delivery.

---

> [!CAUTION]
> **Legal Disclaimer & Strict Authorization Boundaries**
>
> This research is published strictly for defensive, educational, and
> authorized security auditing purposes.
>
> - **Permitted scope:** reproduction on hardware **you own outright**,
>   purchased through authorized retail channels, on your own bench.
> - **Prohibited:** any ISP-leased / AirFiber-managed CPE, carrier
>   infrastructure, or production ACS endpoints. Every CWMP exchange in this
>   repository was performed against a **locally hosted fake ACS**.
> - The reproduction requires an **authorized bench root channel** to stage
>   the laboratory environment (see `docs/CHAIN.md` §2). It is a research
>   harness, not an attack tool for un-owned equipment.

---

## Repository structure

```
.
├── README.md                     # this overview
├── LICENSE.md                    # PolyForm Noncommercial 1.0.0
├── advisory/
│   └── SECURITY-ADVISORY.md      # formal advisory: both models, CVSS, disclosure
├── analysis/                     # source-level analysis
│   ├── 01-cwmp-trust-model-and-pinning.md    # RIL pin bundle, verify_callback, proto_CheckCertificate
│   ├── 02-username-sed-injection-deep-dive.md # the ManagementServer.c:86 sink
│   ├── 03-transfer-kill-switch-analysis.md   # xfrConnected → eDownload_status → "skipping CA check"
│   ├── 04-bench-arming-reproduction.md      # original bench methodology
│   ├── 05-remediation-and-hardening.md      # hardening guidance
│   ├── 06-model-compatibility.md            # 6J11 (Qualcomm) vs 6J01 (MediaTek) matrix
│   └── 07-live-proof-6J01.md                 # first end-to-end live capture
├── patches/                      # vendor-ready fixes
│   ├── 01-validate-acs-username.patch           # whitelist the Username parameter
│   ├── 02-mandatory-certificate-verification.patch  # remove the verification-skip gate
│   ├── 03-scope-and-clear-transfer-flags.patch  # scope transfer flags; clear on disconnect
│   └── README.md
├── evidence/                     # verbatim captures, parallel per lineup
│   ├── 6j01/                      # the MediaTek run (2026-12-11)
│   │   ├── 01-acs-session-log.txt    # the fake-ACS transcript (PC side)
│   │   ├── 02-device-cwmp-log.txt    # the injection command + kill-switch arm
│   │   ├── 03-root-proof.txt         # id / marker / shadow after the delivery
│   │   ├── 04-tls-acceptance.txt     # self-signed accepted, pristine pinning
│   │   └── 05-session-failures.txt   # every delivery failure mode hit
│   ├── 6j11/                      # the Qualcomm run (2026-12-11)
│   │   ├── 01-acs-session-log.txt    # transcripts, arm + exploit modes
│   │   ├── 02-device-cwmp-log.txt    # arm + self-signed + both injections, one block
│   │   ├── 03-root-proof.txt         # shadow: blank -> payload hash
│   │   ├── 04-tls-acceptance.txt     # armed leg + the 0x116A74 flag byte
│   │   └── 05-session-failures.txt   # the pin-generation mismatch trap
│   └── README.md                 # the two-run index
├── reproduction/
│   ├── fake_acs.py               # the two-mode bench ACS
│   ├── listen9999.lua            # transfer listener for the arm leg
│   ├── staged_payload.sh          # payload script invoked by the Username value
│   ├── mock_cwmp_kill_switch.py   # offline simulation of the sink and the gate
│   └── README.md                  # bench procedure; the one-command orchestrator
│                                   used for the live runs is not published
├── findings/                      # the seven session requirements
│   ├── 01-username-length-validation.md
│   ├── 02-session-semantics.md
│   ├── 03-kill-switch-gate.md
│   └── 04-bench-pitfalls.md
└── docs/
    ├── CHAIN.md                  # the chain, step by step, with preconditions
    └── MODEL-NOTES.md            # both lineups: access surfaces, variants, quirks
```

## The chain in one page

```
 (bench)                                 (device: JIDU6101, factory state)
 ───────                                 ───────────────────────────────
 authorized bench root SSH ──────────▶  stage lab environment:
                                          • clock sync
                                          • pin bundle backup
                                          • lab CA+leaf pin installed
                                          • dnsmasq: acs.oss.jio.com → bench PC
                                          • tr069 interface = br-lan
                                          • CWMP state wiped  (bootstrap profile)
                                          • :9999 transfer listener
                                          • /tmp/pwn.sh staged
 start fake_acs.py (arm mode) ───────▶
                                          fresh cwmpc
                                            │ bootstrap Inform
 fake ACS answers POST-by-POST ◀──────────┤ 1: InformResponse
 (one response per request)               │ 2: SetParameterValues
                                          │    Username = "$(sh /tmp/pwn.sh)"
                                          │    └── executes AS ROOT:
                                          │        passwd + marker
                                          │ 3: Download
                                          │    └── in-session transfer → :9999
                                          │        xfrConnected()
                                          │        eDownload_status = 1   (ARMED)
                                          │ 4: 204 No Content
 verify: ssh root@device ◀──────────────  password set by the payload
 cleanup: stock config restored
```

Every numbered arrow is captured verbatim in `evidence/`.

## Why this matters

Both weaknesses are in production code, not in any staging artifact:

- `ManagementServer.c:86` concatenates the ACS-supplied `Username` into a
  root `sed` command with no validation and no escaping.
- `transfer.c:772` / `protocol.c`: any file transfer sets a sticky flag
  that makes `proto_CheckCertificate()` skip all certificate verification.
  A self-signed ACS certificate is then accepted with the factory pinning
  untouched (`evidence/6j01/04-tls-acceptance.txt`).
- Neither weakness depends on the WebUI, on any password, or on a specific
  firmware build quirk. The advisory documents the same sink on the
  Qualcomm JIDU6J11.

## Requirements for reproduction

- A JIDU6101 or JIDU6J11 you own, on your bench, LAN-reachable from the PC.
- Root access to the unit over SSH for staging the lab environment. Only
  the staging uses SSH; the chain itself is delivered over CWMP.
- Python 3.10+ with `paramiko` and `cryptography`. The PC listens on
  TCP 8443 for the device.

`reproduction/README.md` has the full procedure. `findings/` lists the
seven session requirements; the delivery fails silently if any of them
are violated.

## Related

The WebUI header chain is a separate advisory, `jidu-header-to-root-advisory`
(JIDU6J11 only; the 6J01 ships that password path patched).
