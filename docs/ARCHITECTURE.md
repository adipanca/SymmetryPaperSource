# Architecture

## Components and message flow

```
 UE (UERANSIM nr-ue)        gNB        AMF         SMF                UPF relay           DN-AAA (FreeRADIUS)
 EAP peer, 5GSM             NGAP       N1 relay    EAP authenticator  RADIUS client       rlm_eap_edhoc
 edhoc/ (initiator)                                (radius-client.c)  (eap-relay.c)       edhoc/ (responder)
   |-- PDU Session Establishment Request --------->|
   |<-- PDU Session Authentication Command (EAP-Request/Identity)
   |-- Authentication Complete (EAP-Response/Identity "@edhoc.internet") -->|-- UDP 3870 -->|-- RADIUS -->|
   |<------------------------------- EAP-Request/EDHOC (start) ------------------------------------------|
   |-- Message1 (3 EAP fragments) ------------------------------------------------------------------------>|  Algorithm 4
   |<------------------------------- Message2 (7 fragments) ---------------------------------------------|
   |-- Message3 (4 fragments) ---------------------------------------------------------------------------->|  Algorithm 6
   |<------------------------------- Message4 (1 fragment) ----------------------------------------------|
   |-- empty ACK ---------------------------------------------------------------------------------------->|
   |<-- PDU Session Establishment Accept (EAP-Success) ... or Reject #29 (EAP-Failure)
```

Secondary authentication runs inside PDU session establishment (TS 23.502,
clause 4.3.2.2.1, before the SM policy association). The SMF is the EAP
authenticator; it forwards EAP messages to the UPF relay, which speaks
RADIUS (RFC 2865/3579, EAP-Message fragmentation, Message-Authenticator) to
the DN-AAA. The AMF delivers the N1-only PDU Session Authentication
Command/Result over a DL NAS Transport. Primary authentication is the
unmodified 5G-AKA of Open5GS.

EAP-EDHOC payloads larger than 1,000 bytes are split into EAP-EDHOC fragments
(1 flags byte, 2-byte total length in the first fragment); RADIUS carries
each EAP message in 253-byte EAP-Message attributes. The proposal needs
15 RADIUS round trips (3 + 7 + 4 + 1).

## Where each part of the protocol lives

| Part | File | Notes |
|---|---|---|
| X-Wing (draft-connolly-cfrg-xwing-kem-09) | `edhoc/edhoc4.c` | ML-KEM-768 (PQClean) + X25519 (libsodium), SHA3-256 combiner; KAT in `edhoc/xwing_kat.c` |
| Message1-4, key schedule, MAC_2/MAC_3, ML-DSA-44 signatures, MSK/EMSK | `edhoc/edhoc4.c` | Algorithms 3-7; AEAD AES-128-GCM (mbedTLS), HKDF-SHA256 |
| KeyID_B = SHA-256(pk_B), inner KeyID check | `edhoc/edhoc4.c` | `edhoc4_r_open_msg1`: TH_1 binds the clear KeyID_B, Plaintext1 repeats it |
| DN-AAA record store, in-memory KeyID index, commit, erasure | `edhoc/edhoc4_db.c` | two-slot `rec.bin` per UE; one `fdatasync` per commit; old slot erased by a worker thread |
| UE record CUR/NEXT, write-ahead, promotion, fallback | `edhoc/edhoc4_db.c` | `ue.rec`; NEXT stored before Message3; fallback to CUR only on an explicit EAP-Failure after Message1 |
| Peer VK pinning (fail closed) | `edhoc/edhoc4.c` (`edhoc4_pin_peer`), `edhoc/edhoc4_db.c` (`edhoc4_ue_init_ctx`) | UE trust anchor `dn.vk`, `dn.id_cred` next to `ue.rec`; `E4_ERR_NOPIN` (-12) without it |
| Message1 replay cache, rate limit, rejection counters | `edhoc/edhoc4_db.c` (`edhoc4_db_handle_msg1_from`) | ring of 8 SHA-256(ct_B) per KeyID; token bucket per RADIUS client; `E4_ERR_REPLAY` (-13), `E4_ERR_RATE` (-14) |
| One handshake per UE record | `edhoc/edhoc4_db.c` (`edhoc4_ue_lock`), `ueransim/*.patch` | `flock` on the UE record directory; UERANSIM queues the EDHOC start of another PDU session |
| Next-key pool (pregen / inline) | `edhoc/edhoc4.c` (`edhoc4_pool_*`) | mlocked, refill thread, zeroized; tests in `edhoc/test_key_pool.c` |
| EDHOC methods 0-3 (RFC 9528) | `edhoc/edhoc03.c` | baselines T0-T3 |
| FreeRADIUS EAP type 56 | `freeradius/rlm_eap_edhoc/rlm_eap_edhoc.c`, `freeradius/*.patch` | anonymous-NAI check, fragmentation, MPPE keys from the MSK, optional EMSK export |
| UE EAP-EDHOC peer | `ueransim/*.patch` (`src/ue/nas/sm/transport.cpp`) | config `secondaryAuth.identity`, `secondaryAuth.xwingNextKeygen`; record path `EDHOC_UE_REC` |
| SMF authenticator, UPF relay, AMF delivery | `open5gs/*.patch` | `secondary_auth` in `smf.yaml`; relay addresses and RADIUS secret from the environment (`bench/run_5gc.sh`) |
| Timing instrumentation | `[E4T]` lines (UE, gNB, SMF, UPF, rlm_eap_edhoc) | only with `E4_TIMING=1`; CLOCK_MONOTONIC µs, no key material (MSK as an 8-byte SHA-256 tag) |

## Upstream bases

| Project | Base | Patch |
|---|---|---|
| FreeRADIUS | tag `release_3_2_6` | `freeradius/freeradius-release_3_2_6-eap-edhoc.patch` (EAP type 56 in the dictionary and `eap_types.h`; OpenSSL 3.x runtime check relaxed for the EAP-TLS Hybrid baseline) + module `freeradius/rlm_eap_edhoc/` |
| UERANSIM | tag `v3.2.7` | `ueransim/ueransim-v3.2.7-eap-edhoc.patch` |
| Open5GS | commit `70310979c` (`v2.7.2-173-g70310979c`) | `open5gs/open5gs-70310979c-secondary-auth.patch` |

## Tests

| Test | Command | Checks |
|---|---|---|
| `edhoc4_xwing_kat` | `make -C edhoc test` | X-Wing test vectors |
| `edhoc4_selftest` | idem | 2 UEs x 5 runs, keys match, rotation and erasure, stale key refused; T8: leaked sk_B + rogue ML-DSA key refused (E4_ERR_PEER), no pin refused (E4_ERR_NOPIN) |
| `edhoc4_dbtest` | idem | KeyID index, tampered Message1, failure injection (lost messages, crashes with SIGKILL inside the commit), restart, 100 anonymous UEs; T9: replay (0 Decaps), forged ct_B (1 Decaps, 0 signatures), unknown KeyID, token bucket; T10: two UE threads on one record (1000 x), DN-only commit race |
| `edhoc4_test_key_pool` | idem | 1000 runs unique keys, failed run wipes its key, 100 parallel runs, empty pool fallback, restart, inline |
| `edhoc4_inline_identity` | idem | inline transcripts equal `edhoc/inline_identity.expected` |
| `edhoc03_selftest` | idem | methods 0-3 |
| T1-T7 | `bench/tamper_tests.sh` | Message1 tampering against the live DN-AAA (T7: KeyID_B in Plaintext1 differs from the header, refused) |
| T8 over RADIUS | `bench/tamper_t8.sh` | rogue radiusd with the leaked sk_B and its own ML-DSA key; the UE must refuse message_2 (`OLD_BENCH=` runs the same attack against a build before the pin) |
