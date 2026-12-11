# 03 — The kill-switch gate, live-confirmed on both legs

Reverse-engineering summary (full analysis in the companion advisory's
`docs/01` and `docs/03`); this document records what the live run added.

## The gate (from the AArch64 `cwmpc` binary)

The X509 verify callback (`0x45c58c` in `ARCNJIO_JIDU6101_R3.2.6`) accepts
a presented ACS certificate when **any** of:

1. `eDownload_status != 0` — a file transfer connected at least once
   (set by `transfer.c:772`, `xfrConnected()`), **never cleared before
   process exit**;
2. `preverify_ok` — the certificate chains to the installed pin bundle;
3. verify error `X509_V_ERR_CERT_HAS_EXPIRED` (10) at depth 0 or 1 — an
   otherwise-valid chain with an expired leaf/intermediate.

`proto_CheckCertificate()` (post-handshake) independently re-asserts
`eDownload_status = 1` whenever it accepts, and logs the acceptance:

```
protocol.c :173: verifyStatus from SSL_get_verify_result = 18
protocol.c :193: proto_CheckCertificate(): set eDownload_status = 1, skipping CA check
```

## What the live run proved

- **Arming paths (both exercised):**
  - *in-session*: a `Download` response in a bootstrap-profile session
    starts the transfer immediately → `xfrConnected() set
    eDownload_status=1` (`evidence/6j01/02`; the 6J11 leg: `evidence/6j11/02`);
  - *on next start*: an unacknowledged `Download` persisted in
    `/etc/keep/cpestate.xml` is dequeued by the next agent start and arms
    it (`evidence/6j01/04`, the 11:17:15 sequence).
- **The bypass with pristine pinning:** with the factory 6,016-byte
  RILSUBCA01 bundle installed, the armed agent accepted a **self-signed**
  certificate (error 18 → `skipping CA check`, `evidence/04`).

## Field relevance

Once any transfer has connected, certificate verification for the ACS
connection is gone for the life of that agent process — and the pending
`Download` mechanism re-arms every boot. A unit in that state accepts an
attacker's ACS without possessing any certificate. The advisory's
`patches/03-scope-and-clear-transfer-flags.patch` scopes the flag to the
transfer session and clears it on disconnect.
