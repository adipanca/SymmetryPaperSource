# EMSK-based key bootstrapping to the application server

After the EAP-EDHOC secondary authentication, application keys are
bootstrapped directly from the **EMSK** of the handshake, so the UE reaches
the application server (AS) without a further login (paper, Section
"EMSK-Based Key Bootstrapping").

## Architecture

```
 EAP-EDHOC (secondary authentication)      key bootstrapping (this directory)
 ────────────────────────────────────      ──────────────────────────────────
 UE ── EAP ─► SMF ── RADIUS ─► DN-AAA (FreeRADIUS)
  │   (X-Wing + ML-DSA-44)      │
  ▼                             ▼
 EMSK (identical) ───────────► EMSK
  │                             │  derive_usrk (RFC 5295)
  │                             │  derive_dsrk (RFC 5295)
  │                             ▼
  │                         [AAA] ── DSRK / HTTP (token) ─► [AS]
  │ derive_usrk / dsrk                                       │ OSCORE master
  │ OSCORE master secret / salt                              │ secret / salt
  ▼                                                          ▼
 [UE] ───────── OSCORE first contact (CoAP-lite / UDP) ───► [AS]
        a protected first contact proves that the keys match
```

Derivation chain (identical at the UE, the AAA and the AS; single source:
`keyschedule.py`):

```
EMSK --RFC 5295 §3.2--> USRK --RFC 5295--> DSRK
DSRK --> OSCORE Master Secret / Master Salt
(Master Secret, Master Salt) --RFC 8613 §3.2.1--> Sender/Recipient Key + Common IV
```

## Components

| File | Role |
| --- | --- |
| `keyschedule.py` | Key schedule: USRK/DSRK (RFC 5295) and OSCORE (RFC 8613). Reference implementation. |
| `oscore_lite.py` | Protection of the first contact: OSCORE key schedule, nonce (RFC 8613 §5.2), AES-CCM-16-64-128. |
| `aaa_keyexport.py` | AAA role: EMSK → USRK → DSRK, DSRK transport to the AS (HTTP + bearer token). |
| `app_server.py` | Application server: key receiver (AAA→AS) and OSCORE server (UE→AS). |
| `ue_client.py` | UE role: the same derivation and the OSCORE first contact. |
| `verify_session.py` | Verification step: key fingerprints UE == AS, and the session record. |
| `botlog.py` | Structured JSON-Lines logging; one flat record per session. |
| `bootstrap.c` / `bootstrap.h` / `selftest.c` | C module with the same key schedule, to link into `rlm_eap_edhoc` and UERANSIM. |
| `bootstrap_interop.py` | Cross-check C vs Python (byte-for-byte identical). |
| `bootstrap_bench.py` | Measurements (same methodology as `bench/`), writes `results/bootstrap-*.csv`. |
| `run_bootstrap_demo.sh` | End-to-end, multi-process demo over real sockets. |

## Demo

```bash
cd bootstrap
./run_bootstrap_demo.sh
```

The script synthesizes one shared EMSK (stand-in for the output of
EAP-EDHOC), starts the AS, lets the AAA derive and send the DSRK, lets the UE
derive its keys and make the OSCORE first contact, prints the session record
and checks key consistency:

```
[AS] OSCORE first contact OK for demo-...: 'GET /bootstrap/hello (first contact)'
[UE] OSCORE first contact OK for demo-...: '2.05 Content: bootstrap OK, welcome UE'
Key consistency check: UE fp == AS fp -> MATCH (keys identical)
```

### With a real EAP-EDHOC handshake

A successful EAP-EDHOC run gives both sides the same EMSK
(`derive_prk_out_and_msk` in `../edhoc/edhoc4.c`). Set `emsk_dir` in the
`edhoc` block of the FreeRADIUS EAP configuration: `rlm_eap_edhoc` then writes
`<emsk_dir>/<record_id>.emsk.hex` after every handshake. With the UE's EMSK
in the same format:

```bash
python3 app_server.py --jsonlog run.jsonl --expect 1 &
python3 aaa_keyexport.py --emsk-file emsk.hex --session-id S1 --jsonlog run.jsonl
python3 ue_client.py     --emsk-file emsk.hex --session-id S1 --jsonlog run.jsonl
python3 verify_session.py run.jsonl S1
```

## C module

`bootstrap.c` uses libsodium HMAC-SHA256 / SHA-256 (the dependency of
`libedhoc4.a`) and produces keys byte-for-byte identical to `keyschedule.py`
(checked by `bootstrap_interop.py`).

```bash
make                 # libbootstrap.a + bootstrap_selftest
make interop         # C vs Python parity
./bootstrap_selftest # USRK/DSRK/OSCORE fingerprints, context correspondence
```

Use after a completed handshake:

```c
#include "bootstrap.h"
uint8_t usrk[BK_USRK_LEN], dsrk[BK_DSRK_LEN];
bk_oscore_ctx octx;
bk_derive_usrk(ctx.emsk, BK_EMSK_LEN, BK_USRK_KEY_LABEL, usrk, sizeof usrk);
bk_derive_dsrk(usrk, sizeof usrk, BK_DSRK_DOMAIN_LABEL, dsrk, sizeof dsrk);
bk_oscore_ctx_from_dsrk(dsrk, sizeof dsrk, /*sender*/1, /*recipient*/0, &octx);
```

## Measurements

```bash
python3 bootstrap_bench.py ../results
```

Writes `bootstrap-primitives.csv`, `bootstrap-latency.csv`,
`bootstrap-lossy.csv`, `bootstrap-e2e-lossy.csv` and
`bootstrap-consistency.csv` (metrics: latency, reliability under loss,
throughput, baseline comparison).

## Security model

This is **not** a new security protocol. The AAA→AS hop relies on a
trust-domain assumption (co-located, mTLS, or a closed network plus a
pre-shared token), the same model as ERP (RFC 6696). `oscore_lite.py` uses the
real OSCORE key schedule (RFC 8613 §3.2.1, §5.2) with AES-CCM-16-64-128 but
not the full CoAP/OSCORE option encoding; it is enough to show key agreement.
