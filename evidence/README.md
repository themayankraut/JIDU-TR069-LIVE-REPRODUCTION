# evidence — index

Verbatim captures from the two live runs, in parallel structure. Unit
serials and MACs are redacted (`[UNIT-SERIAL-REDACTED]` where a log line
contained one); nothing else in the quoted lines is altered.

| File | 6J01 run (MediaTek) | 6J11 run (Qualcomm) |
| :--- | :--- | :--- |
| `01-acs-session-log.txt` | the fake-ACS transcript: four client POSTs answered in order | same, plus the exploit-mode (self-signed) transcript |
| `02-device-cwmp-log.txt` | the injection command + the kill-switch arm | same, one contiguous block: pending-Download dequeuue, arm, self-signed acceptance, both injection commands |
| `03-root-proof.txt` | `id`, marker, shadow hash, attribution checks | same; the shadow slot went from blank (pre-delivery) to the payload hash |
| `04-tls-acceptance.txt` | armed leg: self-signed certificate accepted with pristine factory pinning | same, plus the directly-readable flag byte at `0x116A74` |
| `05-session-failures.txt` | every delivery failure mode hit during the run | the pin-generation mismatch trap (`TLSV1_ALERT_UNKNOWN_CA`) |

Both runs used the PC-hosted fake ACS (`reproduction/fake_acs.py`) with
the lab pin bundle staged over an authorized bench channel. The 6J11's
earlier cold runs (the on-device `s_server` variant) are documented in
[`../analysis/04-bench-arming-reproduction.md`](../analysis/04-bench-arming-reproduction.md).
