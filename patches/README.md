# Vendor Patches — Applicability

These unified diffs are illustrative reconstructions from disassembly and live log
capture; the firmware is closed-source and exact line numbers vary by build. They
describe the **required semantic changes**, not a drop-in patch for a specific tree.

| Patch | Function | JIDU6J11 (6J11) | JIDU6101 (6J01) |
| :--- | :--- | :--- | :--- |
| `01-validate-acs-username.patch` | `ManagementServer.c` — `setManagementServer_Username` | Required | Required |
| `02-mandatory-certificate-verification.patch` | `protocol.c` — `proto_CheckCertificate` | Required | Required |
| `03-scope-and-clear-transfer-flags.patch` | `transfer.c` — `xfrConnected` / teardown | Required | Required |

Both lineups share the same `cwmpc` agent and the same two root causes. Apply the
same three changes to both builds. Platform differences that do **not** change the
fixes:

- ACS fallback port: `8443` on both builds (live-confirmed on the 6J01;
  see `../analysis/06-model-compatibility.md` §1);
- arming observability: `0x116A74` memory read (6J11) vs
  `xfrConnected() set eDownload_status=1` log line (6J01);
- 6J01 dropbear rejects blank root passwords, so persistence needs a non-empty
  password or key — the injection itself still executes as root.

See [`../analysis/06-model-compatibility.md`](../analysis/06-model-compatibility.md) and
[`../analysis/05-remediation-and-hardening.md`](../analysis/05-remediation-and-hardening.md).
