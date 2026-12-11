# 02 — CWMP session semantics on the JIDU6101 agent

Each of these was determined empirically against a PC-hosted ACS on the
6J01; violating any of them makes the delivery fail silently or loudly.
The reproduction harness (`reproduction/fake_acs.py`) implements all of
them. The 6J11's original bench harness (see
[`../analysis/06-model-compatibility.md`](../analysis/06-model-compatibility.md)
§2.4) used the on-device pre-fed `s_server` variant, which tolerates the
pipelined response feed — so requirements 1-2 are specific to the
PC-hosted delivery path, while the agent-level facts (cipher offer,
profiles, follow-up POST, URL/port) are shared between lineups.

## 1. Strict request/response matching

The agent sends one HTTP POST per expected ACS method and reads exactly one
response for each. Sending multiple pipelined responses as the reply to the
first POST results in:

```
cwmpSession: Post to ACS failed, Status = 3
             error: illegal http response or read failure
```

The ACS must hold a **queue** (`InformResponse`, `SetParameterValues`,
`Download`, `204`) and answer each POST in order.

## 2. No premature close

`openssl s_server -quiet < file` half-closes the TLS connection when stdin
hits EOF. The FIN arrives while the agent is still POSTing and is read as a
mid-request EOF (packet-level proof in `evidence/05` §2). The ACS must keep
the socket open until the client closes after the final `204`.

## 3. kRSA-only client cipher offer

The agent's TLS client offers only RSA key-exchange suites. A PC-side ACS
built on OpenSSL 3.x must explicitly enable them:

```python
ctx.set_ciphers("ALL:@SECLEVEL=0")
```

otherwise every handshake fails with `NO_SHARED_CIPHER`. TLS 1.2 is
negotiated. (The on-device OpenSSL 1.1.1 `s_server` accepts kRSA natively —
the reason the earlier on-device variant worked at all.)

## 4. Bootstrap vs registered session profiles

- **Bootstrap profile** (`/etc/keep/cpestate.xml` absent): the agent's
  first Inform accepts the full ACS queue — `SetParameterValues` is
  applied and a `Download` is processed **in-session** (the transfer
  starts immediately; this is the reliable delivery window).
- **Registered profile** (state file present): the small event informs —
  generated roughly every 12 s by the connection-request machinery —
  accept exactly **one** ACS method and then close. Long experiments on
  these sessions go nowhere; see `evidence/05` §5.

## 5. The follow-up POST

After the InformResponse the agent immediately sends an empty POST
(`Content-Length: 0`) — the "next method, please" request. The first ACS
method (`SetParameterValues`) is the reply to **that** POST. A server that
waits for a non-empty second request never delivers anything.

## 6. ACS URL and port

With the state file absent the agent falls back to:

```
https://acs.oss.jio.com:8443/ftacs-digest/ACS
```

(captured live: `Connection to host acs.oss.jio.com(192.168.31.1):8443`).
The URL is data-driven from `/etc/cpestate-default.xml`; a bench controls
it via the on-device dnsmasq:

```
uci add_list dhcp.@dnsmasq[0].address='/acs.oss.jio.com/<BENCH_IP>'
```

plus `uci set tr069.@acs[0].interface='br-lan'` so the agent binds its ACS
connection to the LAN side, and a dnsmasq restart.
