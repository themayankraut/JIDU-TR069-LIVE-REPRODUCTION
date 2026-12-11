# 04 — Bench pitfalls on the JIDU6101 (6J01)

Operational notes that cost debugging cycles during the live work. None of
them are vulnerabilities; all of them will bite anyone reproducing the
chain without the harness.

## Device behavior

| Behavior | Detail | Consequence |
| :--- | :--- | :--- |
| Unprovisioned retail self-reset | left overnight in `ont` (retail) mode with no WAN, the unit performed a **full factory reset** on its own (credentials back to defaults, overlay wiped; deploy mode survived in `fw_env`) | re-run from factory state; ~20 min with the harness. Budget bench sessions accordingly. |
| One admin WebUI session | a second login gets `409 Conflict`; `ForcedLogin` is rejected while in factory-default state, plain `Login` is rejected once a session exists | log in once, reuse the session; power-cycle to clear a stuck session |
| `nohup` missing | `ash: nohup: not found` | use plain detached subshells `( cmd >log 2>&1 & )` |
| Blank-password SSH rejected | dropbear refuses a blank root password even with password auth enabled | payloads must deliver a non-empty password |
| log file rotation | `rm /tmp/jioCwmpcLog` while the agent holds it open sends new lines to a deleted inode | restart the agent before reading, or truncate |
| Deploy-mode one-way door | `supportSetDeviceDeployMode` accepts `mod`/`ont`; switching to `ont` also sets `consumer=retail` in `fw_env`, and `retail+ont` unbinds the mode-switch API; factory reset does not clear `fw_env` | do not switch modes on a unit you want to keep in `mod` (multiuser) — the ACS only reprovisions in multiuser mode |
| `supportLogin` | on IDU product type, `supportLogin` with username `admin` and the **serial number** as the password creates a support session — separate from the admin session (no 409) | useful for support/bench access; documented here as a finding in its own right |

## PC-side pitfalls

| Behavior | Detail |
| :--- | :--- |
| Windows firewall | the device must reach the bench PC on TCP 8443 (and the bench PC must reach the device on 22); verify with an on-device probe (`openssl s_client -connect <pc>:8443`) before blaming the chain |
| SFTP unsupported | this dropbear build has no SFTP subsystem — transfer files over SSH with `cat > path` on stdin |
| `tcpdump -i any` | captures use the Linux-cooked (SLL) link type (113), not Ethernet — parse with a 16-byte L2 header |

## Clock

The device clock is unsynced at boot (`ntpSyncUp: No`, months behind).
`date -s @<epoch>` over the bench channel before any TLS work, or the
laboratory certificates fall outside the validity window and the handshake
stalls silently.
