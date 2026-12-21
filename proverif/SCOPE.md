# Scope of the ProVerif models

ProVerif 2.05, symbolic (Dolev-Yao) model. Every query runs in its own ProVerif process
(`run_all.sh`, memory limit 10 GB, timeout 3600 s); `results/SUMMARY.txt` lists time and peak memory per query.

## Sessions

- **Unbounded sessions**: every model of the proposal replicates the run (`!`) with fresh one-time X-Wing key
  pairs per run, except the two negative controls: `edhoc_m4v5_fs_noerase.pv` (one session) and the bounded
  `edhoc_m4v5_nextkey.pv` (secrecy of the next public keys, its own processes).
- Worlds/epochs are tagged in the events (`W0`, `W1`, `W2`); a model that compromises one party's secret puts
  one world in each file (the record table is shared by all processes of a model).

## State

- `table recs(KeyID_B, sk_B, pk_A)`: the DN-AAA's record store, found by KeyID_B = H(pk_B); provisioning inserts
  one record per run; the commit inserts the record of the next key (pcs, recovery, pcs_transition).
- `table vkreg(world, ID_CRED, VK)`: the verification-key registry, written only by provisioning, never by the
  attacker; the UE takes VK_R from it and requires Plaintext2 to carry the same key (the implementation pins
  `dn.vk` / `dn.id_cred`); the DN-AAA does the same for VK_I. `edhoc_m4v5_keysub_nopin.pv` drops the registry on
  the UE side (the implementation before the pin).
- `table uenext` / `recs2` (pcs_transition): the state both parties keep after a completed transition run.
- Compromise in time: `phase 0` (honest runs), `phase 1` (leak after the run: rotated keys, signing keys);
  exposure models (keysub, expose, nosig, pcs_transition) leak a one-time secret at the start of every run.

## Abstractions

- **Key rotation** = fresh keys per replicated run plus epoch models (pcs, pcs_transition, recovery); erasure =
  the erased key is never output again (negative control: fs_noerase, where it is).
- **ML-KEM-768, ML-DSA-44, AES-GCM, HKDF, SHA-256** are ideal symbolic primitives (constructors/destructors), also
  against the quantum adversary; X-Wing is a compact abstraction `xwpk(k, x)`, `xw_ct`, `xw_ss`, `xw_decaps`
  with both halves required to decapsulate (no DH equational theory).
- **Quantum adversary** (`*_quantum.pv`, kci, expose_skA/_skB): oracle `QXW` returns the X25519 half of any X-Wing key or ciphertext
  (and Ed25519 signing keys in the baselines); no oracle for ML-KEM-768 or ML-DSA-44.
- **Not modelled**: timing and other side channels, implementation bugs below the protocol level (the VK pin
  was such a gap: the model always pinned, the code did not; T8 now tests it), denial of service (replay cache,
  rate limit: tested in `edhoc/dbtest.c` T9 and `bench/dos_bench`), unlinkability/anonymity beyond the secrecy of
  ID_CRED_I and ID_CRED_R, and concurrency on one UE record (serialised by the implementation, tested in T10).
- Message4 is an AEAD under K_4 with empty plaintext: whoever knows the session keys can build it, which is why
  Q4 fails in the transition run where both current KEM keys are known (Q2/Q3 hold through the signatures).

## Run time and memory (this machine, 4 vCPU, 2 jobs)

| Model | queries | total time (s) | peak memory per query (MB) |
|---|---|---|---|
| `eaptls_classic_classical.pv` | 11 | 4 | 172 |
| `eaptls_classic_kci.pv` | 3 | 2 | 126 |
| `eaptls_classic_quantum.pv` | 11 | 13 | 368 |
| `eaptls_hybrid_classical.pv` | 11 | 11 | 429 |
| `eaptls_hybrid_kci.pv` | 3 | 4 | 257 |
| `eaptls_hybrid_quantum.pv` | 11 | 14 | 445 |
| `edhoc_m0_classical.pv` | 10 | 3 | 75 |
| `edhoc_m0_kci.pv` | 2 | 1 | 60 |
| `edhoc_m0_quantum.pv` | 10 | 50 | 101 |
| `edhoc_m1_classical.pv` | 10 | 5 | 110 |
| `edhoc_m1_kci.pv` | 2 | 2 | 129 |
| `edhoc_m1_quantum.pv` | 10 | 229 | 659 |
| `edhoc_m2_classical.pv` | 10 | 7 | 174 |
| `edhoc_m2_kci.pv` | 2 | 2 | 96 |
| `edhoc_m2_quantum.pv` | 10 | 101 | 249 |
| `edhoc_m3_classical.pv` | 10 | 16 | 263 |
| `edhoc_m3_kci.pv` | 2 | 5 | 241 |
| `edhoc_m3_quantum.pv` | 10 | 1881 | 2834 |
| `edhoc_m4v5_classical.pv` | 14 | 14 | 1113 |
| `edhoc_m4v5_expose_skA.pv` | 3 | 7 | 639 |
| `edhoc_m4v5_expose_skB.pv` | 3 | 3 | 272 |
| `edhoc_m4v5_fs_noerase.pv` | 11 | 6 | 86 |
| `edhoc_m4v5_kci.pv` | 3 | 11 | 721 |
| `edhoc_m4v5_keysub_nopin.pv` | 3 | 5 | 422 |
| `edhoc_m4v5_keysub.pv` | 3 | 2 | 271 |
| `edhoc_m4v5_nextkey.pv` | 2 | 0 | 19 |
| `edhoc_m4v5_noid_classical.pv` | 1 | 1 | 200 |
| `edhoc_m4v5_nosig_skA.pv` | 3 | 2 | 146 |
| `edhoc_m4v5_nosig_skB.pv` | 3 | 1 | 84 |
| `edhoc_m4v5_pcs.pv` | 6 | 3 | 200 |
| `edhoc_m4v5_pcs_transition.pv` | 13 | 497 | 10119 |
| `edhoc_m4v5_pcs_transition_sigleak.pv` | 7 | 32 | 616 |
| `edhoc_m4v5_quantum.pv` | 14 | 15 | 1110 |
| `edhoc_m4v5_recovery.pv` | 9 | 12 | 322 |
| `edhoc_m4v5_t7_classical.pv` | 1 | 1 | 192 |

All 237 queries: 49 min of ProVerif time.
