# 06 — Model Compatibility: JIDU6J11 (6J11) and JIDU6101 (6J01)

This advisory was originally validated on the Qualcomm JIDU6J11. The same
`cwmpc` chain has since been reproduced end-to-end on the MediaTek JIDU6101
("6J01"). This page records the exact per-model differences so the
reproduction, tooling, and remediation advice apply to both lineups.

---

## 1. Summary matrix

| Property | JIDU6J11 (6J11) | JIDU6101 (6J01) |
| :--- | :--- | :--- |
| SoC | Qualcomm IPQ9574 (ARM) | MediaTek MT7986a (AArch64) |
| Firmware tested | `JIO_JIDU6J11_R3.2.6` (`6j11 3.2.6`) | `ARCNJIO_JIDU6101_R3.2.6` |
| `cwmpc` | `/sbin/cwmpc` (32-bit build) | `/sbin/cwmpc` (AArch64) |
| Compile-time ACS port | **8443** | **8443** (live-confirmed: `Connection to host acs.oss.jio.com(192.168.31.1):8443`) |
| ACS URL in state file | `https://acs.oss.jio.com:8443/...` | `https://acs.oss.jio.com:8443/ftacs-digest/ACS` (fallback = `/etc/cpestate-default.xml`) |
| Arming detection | flag at `/proc/<pid>/mem` offset `0x116A74` | log line `xfrConnected() set eDownload_status=1` (AArch64 offset not used) |
| Pending-Download state file | `/etc/keep/cpestate.xml` | `/etc/keep/cpestate.xml` |
| SPV rewrite target | `/etc/cpestate-default.xml` | `/etc/cpestate-default.xml` |
| F-08 (username `sed` injection) | **Vulnerable** | **Vulnerable** |
| F-09 (sticky `eDownload_status`) | **Vulnerable** | **Vulnerable** |
| Blank-password root SSH | accepted after `passwd -d root` | **rejected** — a non-empty password or key is required |
| `nohup` | present | **absent** (`ash: nohup: not found`) |

Both models share the same two root causes: the `ManagementServer.c:86`
`sed` interpolation and the `transfer.c:772` verify-skip gate. Neither fix
for the WebUI header chain (SECADV-2026-JIDU-001) affects either model.

---

## 2. JIDU6101 (6J01) — decisive evidence

### 2.1 The sink is byte-for-byte the same pattern

```
rpcUtils.c :1711: RPC Method = SetParameterValues
rpcUtils.c :1732: ParameterPathName=Device.ManagementServer.Username value=$(touch /tmp/TR069_ONLY_VIA_CWMP)
ManagementServer.c :86: setManagementServer_Username cmd  =
    sed -i "s/<acsUser>x</<acsUser>$(touch /tmp/TR069_ONLY_VIA_CWMP)</g" /etc/cpestate-default.xml;sync
```

The marker `/tmp/TR069_ONLY_VIA_CWMP` appears within the same second the SPV is
processed. The trap file (`/etc/cpestate-default.xml`) and the shell pattern were
read directly from the AArch64 binary; they are not inferred from the 6J11.

### 2.2 Arming on the 6101

The 6101 build prints the kill-switch transition to its own log:

```
transfer.c :772: xfrConnected() set eDownload_status=1
transfer.c :773: Code calling getXferResponse() from xfrConnected()
```

The harness therefore arms on the log line instead of reading `0x116A74`.
This is model-adaptive, not a weaker check: the log line is emitted by the same
production function that sets the flag.

### 2.3 A fresh process re-arms from the pending Download

The 6101 reproduces the "pending Download persists" behaviour described in
`04-bench-arming-reproduction.md` §6. A `Download` left with `dlStatus=-1` in
`/etc/keep/cpestate.xml` is re-executed on the next agent start:

* the restarted `cwmpc` fetches the pending URL,
* `xfrConnected()` arms the new process,
* the next ACS connection accepts a **self-signed** certificate with the
  pristine 6,016-byte pin bundle in place,
* the SPV executes as root.

This is why the field precondition in the advisory holds across reboots: a unit
with an unacknowledged `Download` is re-armed every time the agent starts, and a
unit with no pending `Download` stays pinned.

### 2.4 Operational differences that break naive tooling

| Pitfall | 6101 behaviour | Fix used |
| :--- | :--- | :--- |
| `nohup` staging | `ash: nohup: not found` — background helpers silently never start | use a plain detached subshell `( cmd >log 2>&1 & )` |
| Blank-password SSH | dropbear logs `User 'root' has blank password, rejected` even with `-B` | deliver a non-empty password (or an authorized key) over SPV |
| Log re-open | `rm /tmp/jioCwmpcLog` while the agent holds it open sends new lines to the deleted inode | truncate/rotate the log or restart the agent before reading |
| Listener race | the single-threaded `openssl s_server` serves the first client only | arm a fresh instance and let it be the first Phase-B client |
| Pipelined responses | `s_server` pre-feeding all responses to the first POST ends in `illegal http response or read failure` | serve **one response per client POST**, in order (see doc 07 §4.2) |
| `s_server` stdin EOF | `-quiet < file` half-closes (FIN) mid-POST; the agent reads EOF | serve from a real HTTP server that reads first, answers, and keeps the socket open |
| TLS cipher offer | agent offers **kRSA suites only**; OpenSSL 3.x servers reject with `NO_SHARED_CIPHER` | `ctx.set_ciphers("ALL:@SECLEVEL=0")` (or serve on-device with OpenSSL 1.1.1) |
| `Username` length validation | an 87-character injection value is rejected — the session aborts after the SPV and nothing is applied | keep the value short: `$(sh /tmp/pwn.sh)` with the payload staged on the device (doc 07 §4.5) |
| Session profile | with a state file present (registered profile) the small event informs abort after one ACS method | deliver in the **bootstrap profile** (wipe `/etc/keep/cpestate.xml`), where the full queue applies and a `Download` is processed in-session |

---

## 3. What this means for the two advisories

* **SECADV-2026-JIDU-002 (this repository):** applies to **both** the 6J11 and
  6J01. The affected-firmware table in
  [`../advisory/SECURITY-ADVISORY.md`](../advisory/SECURITY-ADVISORY.md) lists
  both builds.
* **SECADV-2026-JIDU-001 (header-to-root):** applies to the **6J11 only**.
  The 6J01 ships the fixed password path (`luci.sys.user.setpasswd` plus
  `luci.util.shellquote`); injecting `$(…)` stores the literal string and does
  not execute. See the companion repository's
  `docs/06-model-compatibility.md` (header-to-root advisory).

The two advisories remain independent: fixing the WebUI does not remediate the
CWMP chain, and fixing the CWMP agent does not remediate the WebUI chain. On the
6J01 only the CWMP chain remains; on the 6J11 both remain.

---

## 4. Reset / factory-state note

A factory reset restores the admin credentials and clears the laboratory
artifacts, but it does **not** downgrade the firmware. A reset 6J01 remains
`ARCNJIO_JIDU6101_R3.2.6` and therefore remains patched for the header sink and
vulnerable to the CWMP chain. Root SSH opened by a prior lab run is closed by the
reset; the CWMP chain still needs a way to arm the device (a real ACS transfer, a
persisted pending `Download`, or an authorized bench bootstrap).
