# evidence — index and scope

These are the **verbatim captures of the 2026-12-11 live run** on the
**JIDU6101 (6J01, MediaTek)** proof unit, using the PC-hosted fake ACS.
The unit's serial is redacted (`[UNIT-SERIAL-REDACTED]`) in the log
excerpts; nothing else in those lines is altered.

| File | What it captures |
| :--- | :--- |
| `01-acs-session-log.txt` | the fake-ACS transcript: four client POSTs answered in order |
| `02-device-cwmp-log.txt` | the injection command (`ManagementServer.c:86`) + the kill-switch arm |
| `03-root-proof.txt` | post-delivery verification: `id`, marker, shadow hash, attribution checks |
| `04-tls-acceptance.txt` | the armed leg: self-signed certificate accepted with pristine factory pinning |
| `05-session-failures.txt` | the full debugging trail that forced out each delivery requirement |

**6J11 (Qualcomm) evidence.** The 6J11 runs predate this session's
transcript-based workflow; their decisive verbatim lines — the arming
sequence, the marker attribution, and the `skipping CA check` acceptance —
are quoted in place inside the analysis documents:
[`../analysis/03-transfer-kill-switch-analysis.md`](../analysis/03-transfer-kill-switch-analysis.md),
[`../analysis/04-bench-arming-reproduction.md`](../analysis/04-bench-arming-reproduction.md),
and
[`../analysis/07-live-proof-6J01.md`](../analysis/07-live-proof-6J01.md)
(paragraph "the 6101 reproduces..."). The per-model matrix is
[`../analysis/06-model-compatibility.md`](../analysis/06-model-compatibility.md).
