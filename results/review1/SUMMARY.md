# Reviewer round 1: results

Testbed: one 4-vCPU VM (Linux 7.0.0-38-generic, Ubuntu 24.04), FreeRADIUS 3.2.6 on loopback, key records on
ext4 (durable `fdatasync`). Wire format unchanged: 2,424 / 6,097 / 3,756 / 16 B, 15 RADIUS round trips.
`make -C edhoc test`: **ALL PASS** (X-Wing KAT, selftest incl. T8, dbtest incl. T9/T10, key pool, inline
transcripts identical to the recorded ones, methods 0-3).

## 1. Peer VK pinning (R1.1, R2.5) — security fix

The UE now pins (ID_CRED_R, VK_R) from `dn.id_cred` / `dn.vk` next to its record (written by `edhoc4_keygen`);
PLAINTEXT_2 must carry exactly these values, checked before sigma_R. No pin: `E4_ERR_NOPIN` (-12), fail closed.
The DN-AAA needs a lookup or a pin and always compares VK_I of PLAINTEXT_3.

**T8** (attacker holds the DN-AAA's current one-time sk_B, not its ML-DSA key; signs sigma_R with its own key):

| Case | Before the fix (efa597d) | Current code |
|---|---|---|
| in process (a) DN-AAA's ID_CRED_R | (control: a UE pinned to the rogue VK accepts) | refused, `E4_ERR_PEER`, no MSK |
| in process (b) other ID_CRED_R | — | refused, `E4_ERR_PEER`, no MSK |
| in process (c) UE without pin / DN-AAA without lookup or pin | — | `E4_ERR_NOPIN` / `E4_ERR_NOPIN` |
| over RADIUS (a), rogue radiusd, 20 handshakes | **ACCEPTED 20/20** | refused 20/20, EAP-Failure at the UE, no MSK |
| over RADIUS (b), 20 handshakes | — | refused 20/20 |

**Cost of the fix** (`e2e_after_pin.txt`): in process, 6 x 1,000 handshakes per build, alternating: initiator
median 438.8 → 443.3 µs (+1.0 %), responder 438.3 → 441.9 µs (+0.8 %), within the run-to-run spread of one
build (about 8 %). RADIUS E2E, 200 alternating handshakes each (replay cache and rate limit on):

| | n | mean | median | bytes | RT |
|---|---|---|---|---|---|
| Proposal (pregen, pin) | 200 | 6.388 ms | 6.260 ms | 12,293 | 15 |
| EAP-TLS Hybrid PQC (default config) | 200 | 8.494 ms | 8.167 ms | 25,117 | 28 |

Median difference (EAP-TLS Hybrid − proposal) **+1.907 ms, bootstrap 95 % CI [+1.736, +2.138] ms**.

## 2. Message1 replay cache and DoS counters (R1.5, R2.4)

Ring of the last 8 SHA-256(ct_B) per KeyID (messages that passed the AEAD); a repeat is refused before any KEM
operation (`E4_ERR_REPLAY`, -13); the ring goes with the KeyID at rotation. Per-RADIUS-client token bucket
(`edhoc_msg1_rate` 50/s, `edhoc_msg1_burst` 100, `E4_ERR_RATE`, -14) before the Decaps. Counters
`rej_unknown_keyid`, `rej_replay`, `rej_aead_msg1`, `rej_rate` (module log, per rejection and at exit).

**DN-AAA CPU per message_1** (10,000 each, thread CPU time, `dos.txt`):

| Class | mean | median | p99 | Decaps | Sign |
|---|---|---|---|---|---|
| unknown KeyID | **0.21 µs** | 0.18 µs | 0.21 µs | 0 | 0 |
| replay | **2.71 µs** | 2.38 µs | 2.52 µs | 0 | 0 |
| forged ct_B, valid KeyID | **98.5 µs** | 93.3 µs | 187 µs | 1 | 0 |
| valid message_1 → message_2 | **427 µs** | 386 µs | 962 µs | 1 | 1 |

**T9** (`dbtest`): (a) replayed message_1 in a new session → `E4_ERR_REPLAY`, Decaps count unchanged; (b) forged
ct_B under a valid KeyID → `E4_ERR_AEAD`, exactly 1 Decaps, 0 signatures; (c) unknown KeyID → 0 Decaps; counters +1
each; replay after rotation → old KeyID unknown; token bucket 50/s burst 100 with 150 forged messages: 100-102
reach the Decaps, the rest `E4_ERR_RATE`, another client unaffected. All pass.

## 3. Concurrent sessions of one UE (R1.6, R2.3)

`edhoc4_ue_lock` (flock on the UE record directory) from load to promotion; UERANSIM queues the EAP-EDHOC start of
another PDU session until the running handshake ends (promotion, EAP-Failure or protocol error). **T10**: two UE
threads on one record, started together, **1,000 x 2 sessions, all complete, no desync**; DN-only race (two
sessions under one KeyID reach message_3), **100 x: exactly one commit succeeds, the other `E4_ERR_STATE`, the next
run succeeds**. nr-ue builds with the change. Full-stack test with two PDU sessions: **not run** (needs root for
the TUN devices; not available in this session).

## 4. ProVerif (R1.1-R1.4, R2.6)

Full run: 237 queries, one process each, all concluded (0 NOT CONCLUDED), 50 min of ProVerif time; every query of the
published run gives the same result. Times and memory per model: `proverif/SCOPE.md`; per query:
`proverif/results/SUMMARY.txt`.

**4.1 Explicit VK registry** `vkreg(world, ID_CRED, VK)`, written only by provisioning; UE and DN-AAA take the peer VK
from it and require Plaintext2/3 to carry the same key. All proposal models regenerated: **all results unchanged**
(classical, quantum, kci, pcs, recovery, fs_noerase, noid, t7: as published).

**4.2 Key substitution** (DN-AAA's current sk_B known, ML-DSA keys secret):

| Model | Q2 (DN auth. to UE) | Q3 (UE auth. to DN) | Q4 (key confirmation) | time |
|---|---|---|---|---|
| `edhoc_m4v5_keysub.pv` (registry / pin) | true | true | true | 2 s |
| `edhoc_m4v5_keysub_nopin.pv` (VK_R from Plaintext2) | **false** (attack) | true | **false** | 4 s |

The attack trace of keysub_nopin is the implementation bug fixed in section 1 (outputs in `proverif/`).

**4.3 Source of authentication** (one-time X-Wing secret of one party known in every session, signing keys secret):

| | KCI of the UE (sk_A known: DN auth. to UE, Q2/Q4) | KCI of the DN (sk_B known: UE auth. to DN, Q3) | sk_B exposure (DN auth. to UE, Q2/Q4) | sk_A exposure (UE auth. to DN, Q3) |
|---|---|---|---|---|
| with signatures (`expose_skA/_skB`, quantum oracle `QXW`, `QED`) | true / true | true | true / true | true |
| without signatures (`nosig_skA/_skB`, MAC_2/MAC_3 kept) | true / true | true | **false / false** | **false** |

The KEMs alone give KCI resistance (implicit authentication: only the holder of sk_B obtains ss_B); the signatures are
what keeps a party authenticated when its own one-time KEM secret is exposed.

**4.4 PCS transition** (current one-time keys of both parties leaked at the start, attacker active in the transition
run W1; W2 runs on the keys rotated in W1):

| Query | signing keys secret (`pcs_transition`) | signing keys leaked too (`pcs_transition_sigleak`) |
|---|---|---|
| W1 Q2 / Q3 (authentication) | true / true | **false / false** |
| W1 Q4 (Message4 key confirmation) | **false** (Message4 only under K_4, which the attacker computes) | **false** |
| W1 MSK / EMSK secret | **false / false** (the attacker decapsulates ct_A and ct_B) | **false / false** |
| Nsk_A / Nsk_B secret | true / true | true / true |
| W2 reachable (sanity) | yes | — |
| W2 Q2 / Q3 / Q4 | true / true / true | — (EAD_1/EAD_2 substitutable: no healing until re-provisioning) |
| W2 MSK / EMSK secret | **true / true** (healed) | — |

pcs_transition: 13 queries, 504 s, peak 10.1 GB. The sigleak model with the W2 run did not saturate in 12 GB (also
bounded to one session each); the transition run alone (7 queries, 23 s) already shows EAD_1/EAD_2 can be substituted,
so the next keys are the attacker's.

**4.5** `proverif/SCOPE.md`: sessions (unbounded replication except the two negative controls), state (`recs`, `vkreg`,
phases 0/1), abstractions, what is not modelled, ProVerif 2.05, time and memory per model.

## 5. EAP-TLS fairness

**Chain finding** (`tls_chain.txt`): in the default configuration both FreeRADIUS (`auto_chain = yes`) and the
OpenSSL client send their certificate **and the CA certificate** (2 certificates per direction: Hybrid 8,400 B
C→S, 8,431 B S→C; Classic 1,068 / 1,099 B). Leaf only (`auto_chain = no`, `SSL_MODE_NO_AUTO_CHAIN`): 1 certificate
per direction (Hybrid 4,206 / 4,237 B).

**Same session, 4 rounds x 50 per variant, alternating** (`tls_fair.csv`):

| Variant | bytes msg1/2/3/4 | total | EAP frags | RT | mean | median | median − proposal [95 % CI] | @10 ms RTT (median) |
|---|---|---|---|---|---|---|---|---|
| Proposal (pregen) | 2424/6097/3756/16 | 12,293 | 3/7/4/1 | 15 | 6.388 | 6.260 | — | 156.3 ms |
| EAP-TLS Hybrid PQC, CA chain | 1589/12553/10952/23 | 25,117 | 2/13/11/1 | 28 | 8.494 | 8.167 | +1.907 [+1.736, +2.138] | 288.2 ms |
| **EAP-TLS Hybrid PQC, leaf** | 1589/8359/6758/23 | **16,729** | 2/9/7/1 | **20** | 6.436 | 6.260 | **+0.000 [−0.124, +0.171]** | **206.3 ms** |
| EAP-TLS Classic, CA chain | 289/1648/1264/23 | 3,224 | 1/2/2/1 | 7 | 3.220 | 3.105 | −3.155 [−3.236, −3.022] | 73.1 ms |
| EAP-TLS Classic, leaf | 289/1120/736/23 | 2,168 | 1/2/1/1 | 6 | 2.618 | 2.452 | −3.808 [−3.886, −3.690] | 62.5 ms |

(times in ms, loopback; projection = T + n_RT x 10 ms; the published 25,195 B were measured with an earlier
certificate set, 78 B larger in total; the chain structure is the same.) On loopback the leaf-only EAP-TLS Hybrid PQC is as fast as
the proposal (median difference 0, CI contains 0); its advantage over the proposal disappears there, the proposal
keeps 5 RT fewer (−50 ms at 10 ms RTT) and 4,436 B fewer.

**Raw public keys (RFC 7250)**, in-process OpenSSL 3.2.6 engine (`bench/tls_rpk_sizes`, `tls_rpk.csv`; FreeRADIUS
3.2.6 cannot use RPK, so sizes and fragments only). The engine reproduces the live message 2-4 sizes exactly
(chain 12553/10952/23, leaf 8359/6758/23); its ClientHello is 80 B shorter than the live client's (1,509 vs
1,589 B, same 2 fragments):

| EAP-TLS 1.3 | bytes msg1/2/3/4 | total | EAP frags | RT |
|---|---|---|---|---|
| Hybrid PQC, RPK (ML-DSA-44 keys) | 1521/5479/3899/23 | **10,922** (10,990 with the live ClientHello) | 2/6/4/1 | **14** |
| Classic, RPK (Ed25519) | 237/622/253/23 | 1,135 | 1/1/1/1 | 5 |

With raw public keys EAP-TLS Hybrid PQC is smaller (−1.3 KB) and needs one round trip fewer than the proposal
(14 vs 15); with the VK sent by reference the proposal needs 12 RT (section 6).

**Figures**: `figures/img_communication_breakdown_methods.png` and `figures/img_handshake_computation_grouped.png`
regenerated with the bar "EAP-TLS Hybrid PQC (leaf)" (colours and fonts unchanged; the other ten figures are
byte-identical). The leaf E2E bar comes from this session (6.436 ms; in the same session the proposal took
6.388 ms and the CA-chain variant 8.494 ms).

## 6. Alternative parameter sets (R1.10)

Primitive timings, 3,000 iterations, medians (`params.txt`): ML-KEM-512 KeyGen 17.0 / Encaps 18.6 / Decaps 24.3 µs;
ML-KEM-768 27.8 / 29.8 / 37.3 µs; ML-DSA-44 KeyGen 49.3 / Sign 164.7 / Verify 53.1 µs; ML-DSA-65 92.4 / 261.5 /
85.4 µs; X25519 KeyGen 20.5, DH 22.0 µs.

| Set | per party, pregen | per party, KeyGen in handshake |
|---|---|---|
| (ML-KEM-768, ML-DSA-44) | 349.9 µs | 398.2 µs |
| (ML-KEM-768, ML-DSA-65) | 478.9 µs | 527.2 µs |
| (ML-KEM-512 hybrid, ML-DSA-44) | 325.7 µs | 363.2 µs |

Sizes (`bench/edhoc_sizes.py --params`), all as in the manuscript: (768,44) 2424/6097/3756/16, 15 RT; (512,44)
1720/5393/3756/16, 13 RT; (768,65) 2424/7626/5285/16, 18 RT; (768,44, VK by reference) 2424/4785/2444/16, 12 RT;
(768,65, VK by reference) 2424/5674/3333/16, 14 RT.

## 7. Constrained device

No Raspberry Pi / ARM board available: skipped (the paper uses pqm4 Cortex-M4 cycle counts).

## Files

`t8.txt`, `t8-radius.txt`, `e2e_after_pin.txt`, `dos.txt` / `dos.csv`, `concurrency.txt`, `tls_chain.txt`,
`tls_fair.csv` and `tls-fair/` (raw CSVs, session log), `tls_rpk.csv`, `params.txt` / `params.csv`, `inproc/`
(before/after), `proverif/` (keysub and keysub_nopin outputs), `figures/` (the two regenerated figures).
