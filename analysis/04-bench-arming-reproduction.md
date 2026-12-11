# 04 — Bench Arming Reproduction (No Real ACS): Method and Evidence

## 1. The obstacle

A bench unit fresh from factory has never contacted the real ACS (`acs.oss.jio.com` is unreachable in the lab), so `eDownload_status` is clear and the strict pinning control blocks any fake ACS. Field devices, by contrast, are armed by their own routine management. The reproduction had to **manufacture the field precondition without touching memory** — i.e., make the firmware arm itself through its production `Download` path.

## 2. Ethics and channel separation

The CWMP lab requires on-device setup (DNS override, certificate placement, agent lifecycle). That setup used the header-chain injection from SECADV-2026-JIDU-001 (`REQUESTMETHOD`-based session acquisition + the `changeUserPassword` password-field sink) — **strictly as the bench stand-in for the field trust bootstrap.** Three short payloads open a root SSH channel (`killall dropbear`, `dropbear -B`, `passwd -d root`); everything else (certificate placement, pin swap, DNS override, agent lifecycle) is pushed over that SSH channel — no other WebUI execution channel is invoked at any point. No element delivered by the setup channel is executed by the exploit — the exploit payload travels exclusively as CWMP `SetParameterValues` content, and the marker (below) proves it.

**6J01 exception:** the MediaTek run needed no WebUI bootstrap at all. The header sink is patched on that build, and the unit re-armed from a persisted pending `Download`; the lab only supplied the fake ACS and the transfer endpoint. The §8 procedure is therefore the clean, no-injection variant of the same chain.

## 3. The orchestration

A single script (`b.sh`, ~13 KB) drives both phases autonomously and logs to `/tmp/orch.log`:

**Phase A — arming (trust bootstrap, lab only):**
1. Terminate the factory `cwmpc` (and its procd service) — the lab agent instance must be restartable.
2. Redirect `acs.oss.jio.com` to the bench IP via dnsmasq.
3. Generate a lab CA + leaf on-device; install as the pin bundle (this trust *is* the field stand-in; it exists only so the arming session is accepted). Back up the pristine bundle.
4. Start a local nixio listener on `:9999` — the transfer target.
5. Present the arming stream over TLS: `InformResponse` → `SetParameterValues(Username=x)` → **`Download(URL=http://<device>:9999/f.img)`** → `204`.
6. Start the agent; wait for the armed flag by reading `0x116A74` via `/proc/$PID/mem` (`dd`+`hexdump`). Abort if never armed.

**Phase B — exploit (the actual finding):**
1. Keep only the armed agent instance.
2. **Restore the pristine 6,016-byte RIL pin bundle.**
3. Generate a **self-signed** certificate (`CN=acs.oss.jio.com`, issuer = itself).
4. Present the exploit stream: `InformResponse` → `SetParameterValues Username=$(passwd -d root;touch /tmp/TR069_ONLY_VIA_CWMP)` → `SetParameterValues Username=$(dropbear -B)` → `204`.
5. Wait for the agent's retry; capture all evidence to the log.

## 4. Execution evidence (device clock)

| Time | Event |
| :--- | :--- |
| 18:50:49 | orchestration start; response streams decoded (2,130 + 2,116 bytes) |
| 18:50:57 | `InformResponse` → `SetParameterValues` → **`Download`** received and processed |
| 18:50:59 | **`xfrConnected() set eDownload_status=1`** — armed by production code |
| (gate) | armed PID flags `00 00 00 00 01 00 00 00` verified before proceeding |
| (phase B) | `pin(pristine): 6016`, RIL subject verified; self-signed cert generated |
| 18:52:59 | both `SetParameterValues` processed; sed command logged verbatim |
| 18:53:00 | `verifyStatus = 18` → **`skipping CA check`**; Inform POST delivered |
| 18:52 (mtime) | **`/tmp/TR069_ONLY_VIA_CWMP` exists** — bound to the SPV second |
| 18:54:15 | completion; shadow `root::`, port 22 listening |

## 5. The attribution argument in full

1. The marker's payload arrived **only** inside a CWMP SOAP envelope.
2. Its mtime equals the second in which the agent's own log records the SPV.
3. The setup channel (SSH) delivered nothing that creates that filename, and was idle during Phase B.
4. The pin bundle was restored (size + subject verified) *before* the session that executed the payload.

Therefore the execution is attributable to the CWMP channel under the factory trust configuration, which is the claim under test.

## 6. Reproducibility notes (the delivery hardening map)

The setup channel's password policy constrained payloads to ≤ ~32 characters with no whitespace, quotes, pipes, colons, or backslashes; `nc`, `telnetd`, and busybox `base64` are absent from the firmware, and the injection sink executes asynchronously (no timing side-channel). These constraints shaped the lab bootstrap (two short payloads → SSH → unrestricted upload) and are documented so future researchers do not repeat the dead ends: netcat staging, telnetd, heredocs, header-path reuse, field-sink probing, RPC sweeps, and b64/openssl/lua chunked delivery were all tried and are all unnecessary once the two-payload SSH bootstrap is recognized.

**Bench-channel selection note:** the reference tooling (`JIDU_Flasher_TR069RCE`) authenticates via the header method (`REQUESTMETHOD: Login`) and opens root SSH through the `changeUserPassword` sink (SECADV-2026-JIDU-001), after which every lab-environment change is made over SSH — no other WebUI execution channel is invoked. When the header chain itself is patched, the remaining bench entries are the `administration.lua` diagnostics sink (if reachable on the build under test) or the board's UART console; neither affects the field exploitability of this advisory, which never touches the WebUI.

**Clock-sync preamble (verified live):** a factory-fresh unit has no WAN and no NTP, so its clock can be months behind the operator's workstation — during reproduction the unit's clock read *Sep 18* while the lab certificates (anchored to the workstation) were valid from *Dec 1*. `cwmpc`'s verifier rejected the chain as *not yet valid*, which manifests as a silent TLS stall: TCP connections reach ESTABLISHED, then zero bytes flow and no ClientHello is processed. The fix is a single `date -s <epoch>` before installing the pin bundle (now part of the tool's Phase 0), or generating all certificate material on-device so both ends share the same clock. This failure mode is easy to mistake for a TLS negotiation problem; the discriminating evidence is an `openssl s_client` verify error `num=9:certificate is not yet valid`.

**Tooling pitfalls (each cost a full retry cycle; all now fixed in the reference tool):**

1. *Duplicate-daemon flag reads.* `procd` respawns the factory `cwmpc` roughly ten seconds after the manual instance starts, so `pidof cwmpc` returns two PIDs for most of the arming window. A poll that concatenates the per-PID flag bytes sees `"10"` or `"01"` and an equality test against `"1"` never fires — the device is armed while the tool reports failure. Fix: cull every non-manual instance at the top of each poll, then accept if *any* line parses as `1`. This was confirmed against ground truth (armed PID read `1`, respawn read `0`, detection had seen `"10"`).

2. *`-addext` on OpenSSL 1.1.1s emits SAN only.* `openssl req -x509 ... -addext 'subjectAltName=DNS:…'` succeeds, but the resulting leaf carries no `keyUsage`, `basicConstraints`, or `extendedKeyUsage`. The pin verifier is strict about the leaf profile, so generate the self-signed certificate from a `[v3]` config block instead of `-addext`. Also verify presence with `test -s` plus a short retry loop rather than a single `ls`: one short exec on a long-lived SSH session can return empty output and be misread as a generation failure even when both files exist.

3. *The single-threaded listener's stream is consumed by the first client.* `openssl s_server -quiet < response.bin` serves the static response to the first connection that completes a handshake; later clients get nothing. If a non-armed `procd` respawn wins that race, the armed instance waits forever and Phase B appears to fail. Fix: before opening the Phase-B listener, re-read the flags, kill every non-armed instance, and only then start `s_server` — the armed instance is the only possible first client.

**Arming is per-process, but the pending Download persists (observed live).** The kill-switch byte is process memory, yet the `Download` command that drives the transfer is persisted to `/etc/keep/cpestate.xml`. In this run the manual instance armed at 17:51:57; `procd` then restarted the factory instance at 17:52:11, which read the still-pending `Download` (`CommandKey arm4`, URL `http://192.168.31.1:9999/f.img`, `dlStatus -1`), fetched the file again at 17:53:57, and armed itself — `xfrConnected() set eDownload_status=1` appears again in the log. Three consequences: (a) a unit that has **never** received a `Download` stays pinned across restarts — this is the scoping boundary stated in the advisory; (b) a unit with a **pending, unacknowledged** `Download` re-arms on every agent start, so the armed state is effectively sticky until the ACS acknowledges the `TransferComplete`; (c) a bench harness must wipe `cpestate.xml` and `config.save` before a run (exactly as the reference tool's Phase 0 does) or a previous run's pending `Download` will re-arm the device mid-test. This also explains why a fresh `procd` respawn can read `1` and still be a valid Phase-B client.

## 7. Clean-up

The orchestration restores the pristine pin itself; post-test reversion returned UCI to factory values, removed the DNS override, killed lab listeners, and cleared all lab files and the marker (after evidence capture). The CWMP agent returns to procd management on next reboot.

## 8. MediaTek JIDU6101 (6J01) parity run — clean state, no WebUI bootstrap

The 6J01 was factory-reset and re-tested from a clean baseline. The decisive difference from the 6J11 bench flow is that the MTK run needed **no WebUI bootstrap at all**: the unit already carried a pending, unacknowledged `Download` in `/etc/keep/cpestate.xml`, so every fresh `cwmpc` re-armed itself through production code. The lab therefore only had to provide the fake ACS and the transfer endpoint.

**Phase 0 — clean baseline (SSH or console, owned bench unit):**

```sh
date -s @<epoch>                      # no WAN/NTP; stale clock rejects lab certs
killall cwmpc; ubus call service delete '{"name":"cwmpc"}'
# re-cull any procd respawn before proceeding
```

**Phase A — arm from the persisted Download:**

1. Do **not** delete `/etc/keep/cpestate.xml`; the pending `<Download>` is the arming trigger.
2. Start the local transfer listener (`nixio` on `:9999`) — the MTK firmware has **no `nohup`**, so background helpers must use a plain detached subshell: `( cmd >/tmp/x.log 2>&1 & )`.
3. Start a fresh `cwmpc` and watch `/tmp/jioCwmpcLog` for `xfrConnected() set eDownload_status=1`. Arming typically occurs within ~3 s.
4. Do **not** `rm /tmp/jioCwmpcLog` while the agent holds it open; truncate or rotate it, otherwise new lines go to the deleted inode.

**Phase B — exploit:**

1. Restart `cwmpc` (do not try to reuse the Phase-A PID; a fresh process re-reads the pending `Download` and re-arms deterministically).
2. Serve the self-signed ACS on **`:9443`** (the MTK compile-time default; the 6J11 uses `8443`).
3. Send `SetParameterValues Device.ManagementServer.Username=$(touch /tmp/TR069_ONLY_VIA_CWMP)`.
4. The marker appears within the same second; a second SPV (`$(true)`) confirms repeatability.

**Observed MTK evidence:**

```
transfer.c :772: xfrConnected() set eDownload_status=1
rpcUtils.c :1732: ParameterPathName=Device.ManagementServer.Username value=$(touch /tmp/TR069_ONLY_VIA_CWMP)
ManagementServer.c :86: setManagementServer_Username cmd = sed -i "s/<acsUser>x</<acsUser>$(touch /tmp/TR069_ONLY_VIA_CWMP)</g" /etc/cpestate-default.xml;sync
```

**MTK-specific pitfalls:**

| Pitfall | 6J01 behaviour | Fix |
| :--- | :--- | :--- |
| `nohup` | absent (`ash: nohup: not found`) | use `( … & )` |
| Blank-password SSH | dropbear rejects `root` with a blank password even under `-B` | deliver a non-empty password (or key) via SPV |
| Log re-open | `rm` while the agent holds the fd sends new lines to the deleted inode | truncate/rotate, or restart the agent |
| Single-threaded listener | `openssl s_server` serves only the first client | restart the agent, then let the armed instance be the first Phase-B client |
| ACS port | compiled default `9443` | do not reuse the 6J11 `8443` assumption |
