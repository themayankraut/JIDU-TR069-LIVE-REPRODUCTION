# MODEL-NOTES — JIDU6J11 (6J11) and JIDU6101 (6J01) operational notes

Both lineups ship the same `cwmpc` agent and the same two production
weaknesses (F-08 Username injection, F-09 transfer kill-switch). This
document records what actually differs on the bench, per lineup, side by
side. The compatibility matrix in
[`../analysis/06-model-compatibility.md`](../analysis/06-model-compatibility.md)
is the companion read.

---

## Identity and access surfaces

| Surface | JIDU6J11 (6J11) | JIDU6101 (6J01) |
| :--- | :--- | :--- |
| Firmware tested | `JIO_JIDU6J11_R3.2.6` (Qualcomm IPQ9574) | `ARCNJIO_JIDU6101_R3.2.6` (MediaTek MT7986a) |
| WebUI default creds | `admin` / `Jiocentrum` | `admin` / `Jiocentrum` (verified against the rootfs `/etc/shadow` hash) |
| One admin session | 409 on second login; `ForcedLogin` blocked in factory state | same |
| `supportLogin` (serial-as-password) | IDU product type only — see the 6J01 column | **present**: username `admin` + the device serial creates a separate support session (no 409) |
| Root SSH after CWMP payload | blank password accepted (`passwd -d root` + `dropbear -B`) | blank passwords **rejected** — payloads must deliver a non-empty password |
| SFTP subsystem | dropbear without SFTP | same (`cat > path` over exec) |
| Header-chain bootstrap (WebUI) | **vulnerable** (SECADV-2026-JIDU-001 companion advisory) | **patched** — CWMP chain is the only one that applies |
| CWMP connection-request listener | `:7547` | `:7547` |

## TR-069 agent behavior

| Behavior | 6J11 | 6J01 |
| :--- | :--- | :--- |
| ACS fallback URL / port | `https://acs.oss.jio.com:8443/...` | `https://acs.oss.jio.com:8443/ftacs-digest/ACS` (live-confirmed) |
| Arming observability | flag read at `/proc/<pid>/mem` offset `0x116A74` | log line `xfrConnected() set eDownload_status=1` |
| Pending `Download` re-arm | persists in `/etc/keep/cpestate.xml`; re-arms each agent start | same (live-confirmed, `evidence/6j01/04` and `evidence/6j11/04`) |
| `nohup` | present | **absent** — use detached subshells `( cmd & )` |
| `Username` length validation | not observed (the 6J11 payloads were short by construction) | long values silently rejected — keep values short on both lineups |
| Session profiles | original harness used the on-device pre-fed server | bootstrap vs registered profiles govern full-queue delivery (live-characterized) |

## Delivery variants — both live-proven

| Variant | Proven on | Description |
| :--- | :--- | :--- |
| **On-device server** (`openssl s_server -quiet` fed the response stream) | **6J11** (original bench chain, multiple cold runs) | the fake ACS and the `:9999` transfer listener run on the unit; `acs.oss.jio.com` resolves to the unit itself; all responses pre-fed on connect |
| **PC-hosted server** (`fake_acs.py`, request-matched queue) | **6J01 and 6J11** (both live: `evidence/6j01/`, `evidence/6j11/`) | the fake ACS runs on the bench PC; `acs.oss.jio.com` resolves to the PC; one response per client POST; kRSA suites enabled |

Both variants deliver the same CWMP session — `InformResponse`,
`SetParameterValues(Username payload)`, `Download` (arms the kill-switch),
`204`. The pitfalls that differ between the variants are in
[`../findings/`](../findings/) (PC-hosted requirements, live-characterized
on the 6J01) and
[`../analysis/06-model-compatibility.md`](../analysis/06-model-compatibility.md)
§2.4 (the on-device variant's quirks).

## Bench quirks observed per lineup

| Quirk | Lineup | Detail |
| :--- | :--- | :--- |
| Unprovisioned retail self-reset | 6J01 | left in `ont` (retail) mode with no WAN, the unit performed a **full factory reset overnight** — credentials back to defaults, overlay wiped, deploy mode survived in `fw_env` |
| Deploy-mode one-way door | 6J01 | `supportSetDeviceDeployMode` accepts `mod`/`ont`; switching to `ont` sets `consumer=retail` in `fw_env` and unbinds the mode-switch API; resets do not clear `fw_env` |
| ACS reprovisioning policy | both | the Jio ACS reprovisions only in **multiuser (`mod`)** mode; `ont` (retail/legacy) units are not reprovisioned |
| Clock unsynced at boot | both | `date -s @<epoch>` before any TLS work or the lab certificates fall outside the validity window |
| Log file rotation | both | `rm /tmp/jioCwmpcLog` while the agent holds it open sends new lines to a deleted inode |

## 6J11-only companion material

The WebUI header-chain advisory (SECADV-2026-JIDU-001) applies to the
6J11 **only** — the 6J01 ships the patched password path for that chain.
On the 6J11 the header chain can serve as the bench bootstrap channel for
this CWMP research; on the 6J01 any authorized bench root channel is
used instead.
