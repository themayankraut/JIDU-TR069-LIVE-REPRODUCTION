# 01 — `Device.ManagementServer.Username` length validation

**Finding class:** operational limit on the F-08 injection sink.
**Discovered live:** 2026-12-11, during the delivery hardening (6J01
run). The 6J11 payloads were short by construction, so the limit was
never probed there — the staged-script delivery pattern below is the
safe shape for **both** lineups.

## Observation

A `SetParameterValues` response whose `Username` value is a long injection
string (87 characters in the live test) is **silently rejected** by the
agent:

- the TLS session is accepted,
- the response is read,
- the session then closes immediately (`client closed early`),
- **no error is logged** on the device,
- the parameter is never written, nothing is executed.

A short value (16 characters, `$(sh /tmp/pwn.sh)`) is accepted and the
command substitution executes as root (`evidence/6j01/02`).

## Implication for delivery (and for the advisory's threat model)

1. **Reproduction:** any payload must be staged on the device and invoked
   with a minimal `$(sh /path/to/payload)` Username value. Direct,
   long inline payloads fail invisibly.
2. **Threat model:** the limit is *not* a mitigation. An attacker who
   controls the ACS path controls the entire `Download` mechanism and can
   place a file on the device at any path via a CWMP `Download` to a
   URL they host, then invoke it with a short `$(sh …)` value. The length
   check only constrains the *shape* of the payload, not the impact.
3. **Silence is the trap:** because the rejection produces no device log
   line, a naive harness fails with no diagnostic. The only observable is
   the early session close on the ACS side (see `evidence/05` §4).

## Recommended fix (in addition to the advisory's patches)

The companion advisory's `patches/01-validate-acs-username.patch`
(whitelist validation of `ManagementServer.Username`) already prevents
`$(`/backticks/`;` from reaching the `sed`. The length limit should be
kept and made **explicit and loud**: reject out-of-policy values with a
CWMP `SetParameterValuesFault` instead of closing the session silently.
