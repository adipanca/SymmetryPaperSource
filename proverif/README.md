# ProVerif models

Symbolic (Dolev-Yao) models of the paper: the proposed protocol
(`edhoc_m4v5_*`), EDHOC Methods 0-3 (`edhoc_m0`-`m3`, T0-T3 in the paper)
and the two EAP-TLS baselines (`eaptls_*`). All models target **ProVerif 2.05**.

```bash
./run_all.sh                                   # every query, one process each -> results/SUMMARY.txt
SUMMARY=/tmp/new.txt ./run_all.sh && ./compare_summary.sh results/SUMMARY.txt /tmp/new.txt
proverif edhoc_m0_classical.pv                 # a single model
```

`run_all.sh` first regenerates the proposal's models with `gen_m4v5.py`
(the primitives are in `m4v5_primitives.pvl`; `edhoc_m4v5_nextkey.pv` is
written by hand). Each query runs in its own ProVerif process with a memory
limit (default 10G, `MEM`) and a timeout (default 3600 s, `TMO`); a query
stopped by a limit is reported as `NOT CONCLUDED`, never as false.
`results/SUMMARY.txt` is the published run; `compare_summary.sh` compares
two runs by model, query and result (time and memory ignored).

## Proposed protocol

The DN-AAA takes `(sk_B, pk_A)` from a record table indexed by
`KeyID_B = H(pk_B)` (table `recs`); `TH_1 = H(KeyID_B, ct_B)`; Plaintext1
repeats `KeyID_B`, and the DN-AAA checks it against the header and checks
`ID_CRED_I` against the record. Verification keys come from an explicit
registry `vkreg(world, ID_CRED, VK)` filled only by provisioning: the UE takes
VK_R by `ID_CRED_R` and requires VK_R in Plaintext2 to equal it, the DN-AAA
does the same for VK_I (the pin of the implementation, `edhoc4_pin_peer`).
X-Wing keeps its two halves visible: a key
pair is (ML-KEM-768 key `k`, X25519 scalar `x`) with `pk = xwpk(k, x)`;
decapsulation needs both halves; the quantum oracle `QXW` recovers the X25519
half but never the ML-KEM-768 half.

| Model | Setting | Expected |
|---|---|---|
| `edhoc_m4v5_classical.pv` | one-time X-Wing keys per run; phase 1 leaks the post-run state (rotated keys) and both ML-DSA keys | sanity false; authentication (Q2-Q4) true; secrecy and identity concealment true; header integrity and T7 true |
| `edhoc_m4v5_quantum.pv` | classical + quantum oracle in every phase | as classical |
| `edhoc_m4v5_kci.pv` | W1: UE keys leaked from the start; W2: DN-AAA keys leaked; quantum oracle | all true |
| `edhoc_m4v5_pcs.pv` | old one-time keys known; runs under rotated keys | sanity false; Q2-Q4, Q10, Q11 true |
| `edhoc_m4v5_fs_noerase.pv` | **negative control**: old keys not erased and leaked (one session) | secrecy and identity concealment **false** |
| `edhoc_m4v5_recovery.pv` | DN-AAA committed, UE kept the old sk_A (Message4 lost); whole state leaks | secrecy of DN-accepted sessions true |
| `edhoc_m4v5_nextkey.pv` | secrecy of the next public keys Npk_A, Npk_B (bounded) | true |
| `edhoc_m4v5_noid_classical.pv` | DN-AAA without the ID_CRED_I check (header-integrity query alone) | false (pk_B is public, anyone can build a Message1) |
| `edhoc_m4v5_t7_classical.pv` | T7: ID_CRED_I public, a deviating UE writes any KeyID_B into Plaintext1 | true (the DN-AAA checks it) |
| `edhoc_m4v5_keysub.pv` | key substitution: the DN-AAA's current sk_B known, ML-DSA keys secret, VK_R from the registry | Q2-Q4 true |
| `edhoc_m4v5_keysub_nopin.pv` | as keysub, the UE takes VK_R from Plaintext2 (implementation before the pin) | Q2, Q4 **false** (attack), Q3 true |
| `edhoc_m4v5_expose_skA.pv` / `_skB.pv` | full protocol, sk_A (resp. sk_B) of every session known; quantum oracle (`QXW`, `QED`) | Q2-Q4 true |
| `edhoc_m4v5_nosig_skA.pv` | signatures removed (MAC_2/MAC_3 kept), sk_A known | Q2, Q4 true (KCI of the UE); Q3 **false** |
| `edhoc_m4v5_nosig_skB.pv` | signatures removed, sk_B known | Q3 true (KCI of the DN); Q2, Q4 **false** |
| `edhoc_m4v5_pcs_transition.pv` | current one-time keys of both parties leaked, attacker active in the transition run W1; run W2 on the keys rotated in W1 | W1: Q2, Q3 true, Q4 **false** (Message4 only under K_4, which the attacker computes), MSK/EMSK false, Nsk_A/Nsk_B secret; W2: all true (healed) |
| `edhoc_m4v5_pcs_transition_sigleak.pv` | as pcs_transition with the ML-DSA keys leaked too; transition run only | Q2-Q4 **false** (EAD substituted: no healing), MSK/EMSK false |

The exposure models put one world in each file: with two worlds in one file a
DN-AAA of one world could serve the UE of the other through the shared record
table, which without signatures ProVerif reports as an attack. Scope,
abstractions, run time and memory: [SCOPE.md](SCOPE.md).

## Baselines

| Method | Classical | Quantum | KCI |
|---|---|---|---|
| EAP-EDHOC Method 0 (SIG-SIG) | `edhoc_m0_classical.pv` | `edhoc_m0_quantum.pv` | `edhoc_m0_kci.pv` |
| EAP-EDHOC Method 1 (SIG-STAT) | `edhoc_m1_classical.pv` | `edhoc_m1_quantum.pv` | `edhoc_m1_kci.pv` |
| EAP-EDHOC Method 2 (STAT-SIG) | `edhoc_m2_classical.pv` | `edhoc_m2_quantum.pv` | `edhoc_m2_kci.pv` |
| EAP-EDHOC Method 3 (STAT-STAT) | `edhoc_m3_classical.pv` | `edhoc_m3_quantum.pv` | `edhoc_m3_kci.pv` |
| EAP-TLS Classic | `eaptls_classic_classical.pv` | `eaptls_classic_quantum.pv` | `eaptls_classic_kci.pv` |
| EAP-TLS Hybrid PQC | `eaptls_hybrid_classical.pv` | `eaptls_hybrid_quantum.pv` | `eaptls_hybrid_kci.pv` |

Settings:

- **classical**: active attacker; honest sessions in phase 0; in phase 1 the
  attacker learns all long-term keys of both parties (forward secrecy,
  identity concealment).
- **quantum**: classical plus an oracle, in every phase, that returns the
  discrete log of any X25519 element and the Ed25519 signing key of any
  Ed25519 public key (Shor, active and harvest-now-decrypt-later). There is no
  oracle for ML-KEM-768 or ML-DSA-44.
- **kci**: W1 leaks the UE's long-term keys from the start and checks that
  the DN is still authenticated to the UE; W2 the reverse.

## Queries

| Query | Meaning | Requirement |
|---|---|---|
| `event(UE_finish/DN_finish)`, `event(UE_send_M1)` | sanity: honest runs complete (expected `is false`) | — |
| Q2 `inj-event(UE_recv_M2) ==> inj-event(DN_send_M2)` | DN authenticated to UE (incl. Npk_A, Npk_B) | R1 |
| Q3 `inj-event(DN_recv_M3) ==> inj-event(UE_send_M3)` | UE authenticated to DN | R1 |
| Q4 `inj-event(UE_recv_M4) ==> inj-event(DN_send_M4)` | key confirmation | R1 |
| Q5, Q5b `attacker(ID_CREDI / ID_CREDR)` | identity concealment | R2 |
| Q6, Q7 `attacker(app_data_UE/DN)` | confidentiality | R3 |
| Q8, Q9 `attacker(MSK_test/EMSK_test)` | key secrecy; forward secrecy (phase-1 leak) | R4, R5 |
| Q10, Q11 `attacker(MSK_test2/EMSK_test2)` in `*_pcs.pv` | post-compromise security | R6 |
| Q2-Q4, messages parsed through `AEAD_dec` | AEAD protection | R7 |
| Q8, Q9 in `*_quantum.pv` | quantum resilience | R8 |
| all queries of `*_kci.pv` | KCI resistance | R9 |
| `DN_acc_M1 ==> UE_send_M1hdr` | Message1 header integrity (KeyID_B, ct_B) | — |
| `DN_acc_inner(h, p) ==> h = p` | T7: KeyID_B in Plaintext1 equals the header | — |

Status rule of the paper's table: ● if a property holds in `*_classical`
and `*_quantum`, ◐ if only in `*_classical`, ○ if it fails classically.
R9: ● if every `*_kci` query holds and Q2/Q3 hold in `*_quantum`.
R6: only the proposal defines a key rotation, so only it has a PCS model;
the baselines are ○ by specification, not by a ProVerif run.

The model files do not depend on whether the implementation generates the
next key pair inside the handshake or takes it from the pre-generated pool:
`new` already models a fresh key used once.
