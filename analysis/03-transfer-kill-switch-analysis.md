# 03 — The Transfer Kill-Switch: `eDownload_status` Analysis

## 1. The design intent

A CPE agent must be able to download firmware from URLs whose TLS certificates may not match the ACS identity. Some implementations relax validation *for the transfer connection*. The Jio IDU agent's implementation of this idea (identical on the 6J11 and 6J01) is catastrophically over-broad: the relaxation is **sticky, session-global, and never reverted**.

## 2. The production path

A genuine CWMP `Download` RPC (as any ACS issues for firmware or configuration pushes) drives:

```
rpcUtils.c :1711: RPC Method = Download
transfer.c :898: Code calling xfrConnected() from startTransfer()
transfer.c :772: xfrConnected() set eDownload_status=1
transfer.c :773: Code calling getXferResponse() from xfrConnected()
```

`xfrConnected()` fires when the transfer TCP connection is established — the flag is set even if the transfer subsequently fails. On the Qualcomm 6J11 the flag lives at `0x116A74` (with its upload counterpart at `0x116A70`):

```
armed:   00 00 00 00 01 00 00 00
```

On the MediaTek 6J01 the same function is present and the build prints the transition to its own log, which is how the bench harness observes arming there:

```
transfer.c :772: xfrConnected() set eDownload_status=1
transfer.c :773: Code calling getXferResponse() from xfrConnected()
```

**No code path clears it before reboot.** (Disassembly review of the Qualcomm `/sbin/cwmpc` found writes at `0x066DC0`/`0x066E30` setting the flags, and no corresponding clear routine reachable from session teardown. The MTK build exhibits the same sticky behaviour across the pending-`Download` re-arm test.)

## 3. The consequence in the verification path

On every subsequent ACS connection, `proto_CheckCertificate` gates on the flag:

```
protocol.c :265: Return Sucess of verify_callback
protocol.c :173: verifyStatus from SSL_get_verify_result = 18
protocol.c :193: proto_CheckCertificate(): set eDownload_status = 1, skipping CA check
```

`verifyStatus = 18` is OpenSSL's `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` / chain-verification failure code — the callback is reporting that the certificate is untrusted. The gate then discards that result. Captured live, with the **factory pin bundle verified in place at that moment**:

```
pin(pristine): 6016
subject=C = IN, ST = MH, L = MU, O = Jio Platforms Ltd, OU = RJIL, CN = acs.oss.jio.com
server cert: subject=CN = acs.oss.jio.com / issuer=CN = acs.oss.jio.com   ← self-signed
→ session accepted; full CWMP Inform delivered (POST /ftacs-digest/ACS)
```

## 4. Why this is worse than a configuration weakness

The flag is set by **the operator's own normal management activity**. The attack precondition is not attacker-supplied state:

- A device that has ever received a firmware/config push is armed.
- A device whose transfer merely *connected* is armed.
- Reboot resets the flag — and the first management cycle after provisioning re-arms it.

For an ISP-managed fleet, the armed state is effectively the steady state. The pinning control — a genuine, strict, well-tested control (doc 01) — is thereby disabled fleet-wide by design.

## 5. Interaction with the injection sink (F-08)

The kill-switch converts the injection's reachability from *"an attacker holding a Jio/RIL-chained certificate"* to *"an attacker who can complete a TCP+TLS handshake."* Combined severity derives from this composition, not from either flaw alone:

```
no transfer ever   → injection reachable only with a genuinely trusted chain (hard)
any transfer once  → injection reachable with a self-signed certificate   (trivial)
```

## 6. Post-exploit noise (documented to prevent misreading)

After the exploit stream is consumed, the agent's subsequent retries against the exhausted test ACS log `Post to ACS failed, Status = 3 error: illegal http response or read failure` — each retry still showing `skipping CA check`. This is expected behavior of a spent test stream, not a failure of the chain; the session that matters completed and executed both `SetParameterValues` before the retries began.
