# 05 — Remediation and Hardening

## 1. Required fixes (patches in `../patches/`)

### 1.1 Kill the shell sink — `ManagementServer.c`

The `sed`-based rewrite of `cpestate-default.xml` must never receive unsanitized CWMP input:

- **Validate** `Device.ManagementServer.Username` against `^[A-Za-z0-9_.@-]{1,64}$` at the RPC boundary; reject non-conforming values with a CWMP fault.
- **Replace the mechanism**, not just the filter: write the state file via a configuration API or a small C routine — never `system()`/`popen()` with interpolated strings. Shell construction from protocol data is the root cause; escaping is mitigation, removal is the fix.

### 1.2 Make certificate verification unconditional — `protocol.c`

Delete the `eDownload_status` gate in `proto_CheckCertificate()`. Transfer endpoints that legitimately need different validation must:

- verify against the **same pinned roots** (URL-scheme/host-scoped exceptions at most), and
- re-enable full verification the moment the transfer socket closes.

A sticky flag that disables transport authentication for the process lifetime converts a maintenance convenience into a permanent downgrade.

### 1.3 Scope and clear transfer state — `transfer.c`

Transfer bookkeeping must be per-connection: set on connect, cleared in the disconnect/teardown path. Binary review of this firmware found **no clear routine reachable from session teardown** — add one and call it.

### 1.4 Platform note (both lineups)

The three fixes are source-level and apply equally to the Qualcomm 6J11 and MediaTek 6J01 builds; only the compiled ACS port (`8443` vs `9443`) and the build's logging differ. One MTK-specific hardening point belongs in the same review: the 6J01's dropbear **rejects blank root passwords even with `-B`**, so persistence payloads that only clear the password do not yield SSH there. Do not treat that as a mitigation of F-08 — the injection still executes arbitrary root commands (the proven payload writes a marker file), and a non-empty password or key delivered over the same SPV provides persistence. Verification must test command execution, not SSH reachability.

## 2. Verification guidance for the vendor's QA

The bugs manifest in a specific state that a naive test plan will miss:

- **Test the armed + pristine-pin state specifically.** A suite that only checks factory-fresh units will pass while the kill-switch remains broken: the flag is set by *normal management*, and the failure only appears afterwards.
- **Fuzz `SetParameterValues` string parameters with shell metacharacter corpora** (`$()`, `${}`, backticks, `;`, `|`) against every parameter that reaches a command or file path — the WebUI and CWMP sinks in this firmware family are two instances of the same class; find the rest by class, not by channel.
- **Assert on the absence of the `skipping CA check` log line** in every ACS TLS test.

## 3. Defense-in-depth (secondary findings from the same audit)

- `dropbear -B` must never be spawnable by unprivileged flows, and blank root passwords must be rejected by policy (the injection chain uses both for persistence).
- `/etc/rc.local` and other boot hooks must not be writable by any non-root context that the management plane exposes.
- The WebUI `changeUserPassword` sink (SECADV-2026-JIDU-001) is an independent root primitive and must be fixed independently — patching it does not affect this advisory and vice versa.
- Account-lockout/credential-state handling under rapid password churn behaved inconsistently during testing; worth a review, though it only *helped* the attacker here by forcing a reset.

## 4. Severity rationale for program owners

Both root causes are reachable **without credentials and without user interaction** from the ACS network position every managed device maintains by design. The composed chain (impersonation → self-signed TLS → root) has no user-visible indicator on the device. Remediation is small, local, and testable — three functions in one agent binary.
