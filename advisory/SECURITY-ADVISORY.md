# SECURITY ADVISORY

**Advisory ID:** SECADV-2026-JIDU-002
**Title:** TR-069 Root Command Execution via `ManagementServer.Username` Injection, Enabled by a Permanent TLS Pinning Kill-Switch
**Vendor:** Jio Platforms Limited / Reliance Jio
**Target:** Jio JIDU6J11 (6J11) and Jio JIDU6101 (6J01) IDU Routers
**Affected Firmware:** `JIO_JIDU6J11_R3.2.6` (`6j11 3.2.6`) and `ARCNJIO_JIDU6101_R3.2.6` (`6j01 3.2.6`) — and any other build sharing the same `cwmpc` CWMP agent
**Classification:** CWE-78 (OS Command Injection), CWE-295 (Improper Certificate Validation)
**CVSS v3.1 Base Score:** 8.9 (Critical)
**CVSS v3.1 Vector:** `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`
*(Note: If the legitimate ACS itself is compromised or operated maliciously — the attacker needs no network position at all — the vector becomes `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` = **10.0 Critical**.)*

---

## 1. Executive Summary

A critical security vulnerability chain exists in the Jio IDU TR-069/CWMP management agent (`/sbin/cwmpc`) on both the JIDU6J11 (6J11) and JIDU6101 (6J01) that allows **any party able to complete a CWMP session as the device's Auto Configuration Server (ACS)** to execute arbitrary operating system commands with superuser (`root`) privileges — **without possessing any certificate**, and **without any user interaction or credentials**.

The chain is composed of two independent firmware flaws:

1. **Permanent TLS Pinning Kill-Switch (CWE-295):** Completing any CWMP file transfer (a routine ACS operation: firmware push, configuration push, or even a transfer that merely connects) sets a sticky `eDownload_status` flag via production code (`transfer.c:772: xfrConnected() set eDownload_status=1`). The flag is **never cleared before reboot**. Once set, `proto_CheckCertificate()` (`protocol.c:193`) skips **all certificate verification** for subsequent ACS connections — accepting even **self-signed** certificates while the factory 6,016-byte RIL pinning bundle remains fully in place.
2. **ACS-Controlled Username → Root Shell Injection (CWE-78):** The `Device.ManagementServer.Username` parameter received in a CWMP `SetParameterValues` RPC is interpolated — unvalidated and unescaped — into a root-level `sed` command in `ManagementServer.c:86`. Shell command substitution (`$(…)`), including multi-command chains separated by `;`, executes with `root` privileges at parse time.

**Field relevance:** Every managed device that has performed *any* transfer since boot already satisfies the precondition of flaw 1 — arming is performed by the operator's own normal management traffic. An attacker who subsequently gains a network position on the ACS path (DNS hijack, on-path interception, or ACS compromise) needs only a self-signed certificate to deliver flaw 2.

### 1.1 Affected models and validation status

The chain is a property of the shared `cwmpc` agent, not of one SoC. It was validated independently on both current IDU lineups:

| Model | SoC | Firmware | F-08 | F-09 | Validated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| JIDU6J11 (6J11) | Qualcomm IPQ9574 | `JIO_JIDU6J11_R3.2.6` | Vulnerable | Vulnerable | Full chain, multiple cold runs |
| JIDU6101 (6J01) | MediaTek MT7986a | `ARCNJIO_JIDU6101_R3.2.6` | Vulnerable | Vulnerable | Full chain, including a no-WebUI run |

The two builds differ only in platform details that matter to reproduction, not to severity: the ACS fallback port is **8443 on both** (live-confirmed on the 6J01 via `Connection to host acs.oss.jio.com(192.168.31.1):8443`); the 6J11 exposes the arming bit at `/proc/<pid>/mem` offset `0x116A74`, while the 6J01 announces the same transition in `/tmp/jioCwmpcLog` (`xfrConnected() set eDownload_status=1`). The state-file target (`/etc/cpestate-default.xml`) and the `sed` sink are identical. See `docs/06-model-compatibility.md`.

**The MediaTek chain is now proven live end-to-end on physical hardware** (2026-12-11): a bench-hosted fake ACS delivered the `Username` injection in a bootstrap-profile CWMP session, the payload executed as root and changed the root password, the attribution marker was created, and the same session armed the transfer kill-switch via a genuine `Download`. Full transcript: `docs/07-live-proof-6J01.md`. Reproduction additionally requires: request-matched HTTP responses (one per client POST), kRSA cipher support on the ACS TLS listener, a `Username` injection value short enough to pass the parameter's length validation (stage the payload on the device and use `$(sh /tmp/pwn.sh)`), and the bootstrap session profile (`/etc/keep/cpestate.xml` absent) for full-queue delivery.

The **header-to-root chain (SECADV-2026-JIDU-001) is patched on the 6J01**: its session module uses `luci.sys.user.setpasswd` and shell-quoted history hashing, so an injected `$(…)` is stored literally. The 6J01 is therefore a live demonstration of independence — immune to the WebUI advisory, fully exposed to this one.

---

## Important Notice & Testing Disclaimer

> [!WARNING]
> **Permitted Hardware Only:** Testing and verification of this advisory must **ONLY** be performed on personally owned hardware purchased legally through Jio's official retail channels.
>
> **Do NOT** execute tests, payloads, or scans against hardware or customer-premises equipment (CPE/IDU/ODU) provided or leased by Jio for active **Jio AirFiber** connections. Testing on service-provider infrastructure violates ISP terms of service, telecommunications agreements, and legal statutes.
>
> **Do NOT** target any production ACS or CWMP endpoint. All analysis behind this advisory was performed against a **locally hosted fake ACS** on the researcher's own bench device.

---

## 2. Technical Vulnerability Descriptions

### Component 1: TLS Pinning Kill-Switch (`cwmpc` — `transfer.c` / `protocol.c`)

- **Vulnerability:** On any CWMP `Download`/`Upload`, `startTransfer()` calls `xfrConnected()` (`transfer.c:898`), which sets the in-memory flag `eDownload_status = 1` (`transfer.c:772`). No firmware code path clears the flag before reboot. The certificate-validation routine then gates on this flag:

  ```
  protocol.c:265: Return Sucess of verify_callback
  protocol.c:173: verifyStatus from SSL_get_verify_result = 18
  protocol.c:193: proto_CheckCertificate(): set eDownload_status = 1, skipping CA check
  ```

- **Impact:** With the flag set, the device accepts **any** ACS certificate — including self-signed (`subject == issuer`) — while the factory pinning bundle (`/etc/acs_middle_certs_pub_pinning.pem`, 6,016 bytes, `O = Jio Platforms Ltd, OU = RJIL, CN = acs.oss.jio.com`) is fully intact. The pinning control is thereby permanently disabled by the very activity it exists to secure.

- **Persistence nuance (verified):** the flag itself is process memory, but a `Download` that has not been acknowledged by the ACS is persisted in `/etc/keep/cpestate.xml` and is re-executed on the next agent start, re-arming the new process. A unit that has *never* received a `Download` therefore remains pinned across restarts, while a unit with an unacknowledged `Download` re-arms on every start until the `TransferComplete` is acknowledged. In field terms a completed transfer keeps the device armed until reboot, which is the conservative claim used above.

### Component 2: `ManagementServer.Username` Command Injection (`cwmpc` — `ManagementServer.c:86`)

- **Vulnerability:** The value received via `SetParameterValues Device.ManagementServer.Username` is embedded, unvalidated, into a shell command that rewrites the CWMP state file:

  ```
  ManagementServer.c :86:  setManagementServer_Username cmd  =
      sed -i "s/<acsUser>x</<acsUser>$(…attacker value…)</g" /etc/cpestate-default.xml;sync
  ```

  Command substitution inside the value executes during shell parsing — as `root`. Multiple commands chain via `;` within a single substitution (demonstrated: `$(passwd -d root;touch /tmp/TR069_ONLY_VIA_CWMP)`).

- **Impact:** Full unconstrained remote code execution as `root`, delivered through the device's designated remote-management protocol. Unlike the previously disclosed WebUI sink (SECADV-2026-JIDU-001), **no password policy or authentication applies** — the CWMP transport itself is the only gate, and flaw 1 opens it.

---

## 3. Exploit Chain Summary

1. **Precondition (free in the field):** The device has completed any CWMP file transfer since boot — routine ACS management. `eDownload_status` is set by production code.
2. **ACS impersonation:** The attacker positions to impersonate the ACS (LAN/WAN path hijack of `acs.oss.jio.com`, on-path interception, or compromise of the ACS itself).
3. **TLS downgrade (F-09):** The attacker presents a **self-signed** certificate. `cwmpc` logs `skipping CA check`; the session proceeds with the factory pin bundle untouched.
4. **Protocol flow:** The attacker's ACS answers the device's periodic `Inform` with `InformResponse`, then issues `SetParameterValues` with `Device.ManagementServer.Username = $(…)`.
5. **Root execution (F-08):** `ManagementServer.c:86` builds the `sed` command; `/bin/sh` evaluates the substitution with `root` privileges.
6. **Persistence options:** The same channel can issue a second `SetParameterValues` to spawn `dropbear -B` (blank-password SSH), re-provision credentials, or modify any root-writable state.

### Evidence (factory-fresh bench reproduction)

The chain was reproduced on a device restored to exact factory state. The arming was performed by a genuine `Download` RPC (production code, no memory writes), after which the pristine pin bundle was restored **before** the exploit session. Decisive log lines:

```
transfer.c :898: Code calling xfrConnected() from startTransfer()
transfer.c :772: xfrConnected() set eDownload_status=1

pin(pristine): 6016
subject=C = IN, ST = MH, L = MU, O = Jio Platforms Ltd, OU = RJIL, CN = acs.oss.jio.com

rpcUtils.c :1732: ParameterPathName=Device.ManagementServer.Username value=$(passwd -d root;touch /tmp/TR069_ONLY_VIA_CWMP)
ManagementServer.c :86: setManagementServer_Username cmd = sed -i "s/<acsUser>x</<acsUser>$(passwd -d root;touch /tmp/TR069_ONLY_VIA_CWMP)</g" /etc/cpestate-default.xml;sync

protocol.c :173: verifyStatus from SSL_get_verify_result = 18
protocol.c :193: proto_CheckCertificate(): set eDownload_status = 1, skipping CA check
```

**Attribution marker:** `/tmp/TR069_ONLY_VIA_CWMP` (mtime = the SPV-processing second) — creatable by no other channel in the test, binding execution to the CWMP session rather than the laboratory setup channel.

**MediaTek JIDU6101 evidence (same sink, different platform):** on a factory-reset 6J01, a freshly started `cwmpc` re-armed from the persisted pending `Download`, connected to a self-signed ACS on port `9443`, and executed the SPV as root. No WebUI request was used at any point. Decisive lines from `/tmp/jioCwmpcLog`:

```
transfer.c :772: xfrConnected() set eDownload_status=1
rpcUtils.c :1732: ParameterPathName=Device.ManagementServer.Username value=$(touch /tmp/TR069_ONLY_VIA_CWMP)
ManagementServer.c :86: setManagementServer_Username cmd = sed -i "s/<acsUser>x</<acsUser>$(touch /tmp/TR069_ONLY_VIA_CWMP)</g" /etc/cpestate-default.xml;sync
```

The marker appeared within the same second. A second SPV (`$(true)`) confirmed repeatability of the parse-time execution.

---

## 4. Remediation & Patches

The following changes are required (unified diffs in `patches/`):

1. **Validate `ManagementServer.Username`** against `^[A-Za-z0-9_.@-]{1,64}$` before any use, and replace the `sed`+`sync` state-file rewrite with a direct configuration API — never a shell command. *(patches/01)*
2. **Make certificate verification unconditional.** Remove the `eDownload_status` gate from `proto_CheckCertificate()`; a sticky transfer flag must never disable transport authentication. *(patches/02)*
3. **Scope transfer state to the transfer session** and clear it on disconnect; if a relaxed path is ever required for a transfer endpoint, that endpoint must still chain to the same pinned roots. *(patches/03)*

Refer to the `patches/` directory for unified diff files.

---

## 5. Independence Statement

This advisory shares no code with the WebUI header-to-root chain (SECADV-2026-JIDU-001). The two sinks reside in different binaries (`cwmpc` vs. LuCI `wcontroller`/`util.lua`), have different preconditions (ACS network position vs. administrative credentials), and must be remediated separately. A fix for either does **not** remediate the other. Hardware confirms this: the 6J01 ships the fixed WebUI password path and remains fully vulnerable to the CWMP chain.
