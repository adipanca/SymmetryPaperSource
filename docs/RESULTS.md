# Results: paper → files

Raw data of every table and figure of the evaluation is in `results/`. Part 1
maps the figures and tables to their files; part 2 lists every number with
its source file and column and is the output of `bench/paper_numbers.py`
(regenerate with `python3 bench/paper_numbers.py`).

Two notes on the data:

- The final protocol (KeyID_B in Message1, TH_1 = H(KeyID_B, ct_B), inner
  KeyID check) is measured in the files with `v5` / `v5pg` in their name.
  `v5pg` = next X-Wing key pair pre-generated (pool); `v5` and the `inline`
  rows = generated in the handshake.
- The method-4 rows of `e2e-lossy.csv` (live loss series) were measured
  before the 32-byte KeyID_B was added to Message1; the round-trip count
  (15), which drives the loss behaviour, is unchanged. Methods 0-3 and the
  EAP-TLS rows of `e2e-handshake.csv` come from an earlier session than the
  method 4 / 6 rows (`bench/merge_v5_handshake.py`); compare methods only
  within one session.

## Part 1: figures and tables

| Paper item | Files (`results/`) | Producer |
|---|---|---|
| Handshake computation and end-to-end time per method (figure, left / right) | `handshake-compute.csv`, `compute-v5/handshake-compute.csv`; `e2e-handshake.csv` (`initiator_ms`, `responder_ms`) | `bench/crypto_bench`, `bench/compute_tls_hybrid.py`; `bench/run_series.sh`, `bench/v5_harness.sh` |
| Same figure, v5-pregen variant (`img_handshake_computation_grouped_v5pg.png`) | `compute-v5pg/handshake-compute-v5pg.csv`, `e2e-handshake-v5pg.csv` | `bench/compute_v5pg.sh`, `bench/v5pg_harness.sh` |
| Communication cost and fragmentation (figure) | `e2e-handshake.csv` (`msg*_bytes`, `msg*_frags`), `mtu-fragmentation.csv` | `bench/run_series.sh`, `bench/mtu_fragmentation.py` |
| Operation counts / primitive costs (table) | `compute-v5pg/crypto-primitives.csv`, `compute-v5pg/crypto-breakdown.csv` | `bench/crypto_bench` |
| Mean / 95th-percentile latency, retransmissions, success rate under loss (figures) | `e2e-lossy.csv` (live), `lossy-network.csv` (fixed-round-trip simulation) | `bench/run_series.sh`, `bench/lossy_bench.py` |
| Stability of methods 0-3 | `e2e-handshake-highn.csv`, `stability-0-3.csv` | `bench/stability_0_3.py` |
| Full 5G core path (table), recovery | `fullstack-handshake-v5pg.csv`, `fullstack-recovery-v5pg.csv`, `fullstack-harness-shared-v5pg.csv` (next key pre-generated); `fullstack-*-v5.csv` (inline) | `bench/fullstack_bench.sh`, `bench/fullstack_analyze.py` |
| Cost of the durable writes | `e2e-storage-flush-v5.csv` | `bench/storage_ablation.sh` |
| Next-key pool tests | `pool-tests-v5pg/` | `bench/pool_tests.sh` |
| In-process computation, pregen vs inline | `m4-inprocess-compute-v5pg.csv`, `m4-inprocess-compute-v5.csv` | `bench/compute_v5pg.sh` |
| Message1 tamper tests T1-T7 | `tamper-v5pg-raw/` | `bench/tamper_tests.sh`, `bench/tamper_analyze.py` |
| Interoperability with pyca/cryptography | `interop.csv` | `bench/interop_check.py` |
| EMSK key bootstrapping (figure panels A1, A2, C, D) | `bootstrap-primitives.csv`, `bootstrap-latency.csv`, `bootstrap-lossy.csv`, `bootstrap-e2e-lossy.csv`, `bootstrap-consistency.csv` | `bootstrap/bootstrap_bench.py` |
| ProVerif output and security table | `proverif/results/SUMMARY.txt` | `proverif/run_all.sh` |

All figures: `notebook/figures.ipynb`, rendered by `bench/render_figures.py`.

## Part 2: numbers



## Loss-free EAP-over-RADIUS harness (one session, 2 x (20 discarded + 100), alternating)

| Number | Value | Source | Column |
|---|---|---|---|
| v5-pregen: n, mean / median / p95 (ms) | 200, 8.518 / 6.916 / 15.926 | `e2e-handshake-v5pg.csv` | duration_ms, method 4, label pregen-run* |
| v5-pregen: 95% CI of the median (ms) | [6.610, 7.221] | `e2e-handshake-v5pg.csv` | duration_ms, method 4, label pregen-run* |
| v5-pregen: UE local / waiting for replies, mean (ms) | 1.447 / 7.071 | `e2e-handshake-v5pg.csv` | initiator_ms / responder_ms, method 4, label pregen-run* |
| v5-inline: n, mean / median / p95 (ms) | 200, 7.842 / 7.293 / 11.264 | `e2e-handshake-v5pg.csv` | duration_ms, method 4, label inline-run* |
| v5-inline: 95% CI of the median (ms) | [7.209, 7.484] | `e2e-handshake-v5pg.csv` | duration_ms, method 4, label inline-run* |
| v5-inline: UE local / waiting for replies, mean (ms) | 1.444 / 6.398 | `e2e-handshake-v5pg.csv` | initiator_ms / responder_ms, method 4, label inline-run* |
| EAP-TLS Hybrid PQC: n, mean / median / p95 (ms) | 200, 11.328 / 9.998 / 18.073 | `e2e-handshake-v5pg.csv` | duration_ms, method 6 |
| EAP-TLS Hybrid PQC: 95% CI of the median (ms) | [9.790, 10.345] | `e2e-handshake-v5pg.csv` | duration_ms, method 6 |
| EAP-TLS Hybrid PQC: UE local / waiting for replies, mean (ms) | 0.867 / 10.461 | `e2e-handshake-v5pg.csv` | initiator_ms / responder_ms, method 6 |
| median difference v5-pregen − v5-inline [95% CI] (ms) | -0.377 [-0.715, -0.052] | `e2e-handshake-v5pg.csv` | duration_ms |
| median difference EAP-TLS Hybrid PQC − v5-pregen [95% CI] (ms) | 3.082 [2.693, 3.557] | `e2e-handshake-v5pg.csv` | duration_ms |
| v5 Message1-4 (B), RADIUS round trips (pregen and inline) | 2424/6097/3756/16, 15 | `e2e-handshake-v5pg.csv` | msg1..4_bytes, radius_round_trips |

## All methods, loss-free harness (methods 0-3, 5: one session; 4, 6: e2e-handshake-v5-m4m6.csv)

| Number | Value | Source | Column |
|---|---|---|---|
| method 0 (SIG/SIG): mean / median (ms); bytes; RADIUS RT | 1.161 / 0.972; 296; 3 | `e2e-handshake.csv` | duration_ms, msg1..4_bytes, radius_round_trips, method 0 |
| method 1 (SIG/STAT): mean / median (ms); bytes; RADIUS RT | 1.277 / 0.989; 240; 3 | `e2e-handshake.csv` | duration_ms, msg1..4_bytes, radius_round_trips, method 1 |
| method 2 (STAT/SIG): mean / median (ms); bytes; RADIUS RT | 0.996 / 0.954; 240; 3 | `e2e-handshake.csv` | duration_ms, msg1..4_bytes, radius_round_trips, method 2 |
| method 3 (STAT/STAT): mean / median (ms); bytes; RADIUS RT | 1.130 / 1.017; 184; 3 | `e2e-handshake.csv` | duration_ms, msg1..4_bytes, radius_round_trips, method 3 |
| method 4 (SIGMA-XWING-PQC): mean / median (ms); bytes; RADIUS RT | 6.545 / 6.438; 12293; 15 | `e2e-handshake.csv` | duration_ms, msg1..4_bytes, radius_round_trips, method 4 |
| method 5 (EAP-TLS-Classic): mean / median (ms); bytes; RADIUS RT | 3.483 / 3.101; 2478; 6 | `e2e-handshake.csv` | duration_ms, msg1..4_bytes, radius_round_trips, method 5 |
| method 6 (EAP-TLS-Hybrid-PQC): mean / median (ms); bytes; RADIUS RT | 8.992 / 8.936; 25195; 28 | `e2e-handshake.csv` | duration_ms, msg1..4_bytes, radius_round_trips, method 6 |

## Computation (primitives x operation counts; in-process handshakes)

| Number | Value | Source | Column |
|---|---|---|---|
| v5-inline: initiator / responder (µs) | 484.917 / 484.917 | `compute-v5pg/handshake-compute-v5pg.csv` | initiator_compute_us, responder_compute_us |
| v5-pregen: initiator / responder (µs) | 430.501 / 430.501 | `compute-v5pg/handshake-compute-v5pg.csv` | initiator_compute_us, responder_compute_us |
| keygen-moved: initiator / responder (µs) | 54.416 / 54.416 | `compute-v5pg/handshake-compute-v5pg.csv` | initiator_compute_us, responder_compute_us |
| eap-tls-hybrid: initiator / responder (µs) | 465.472 / 427.426 | `compute-v5pg/handshake-compute-v5pg.csv` | initiator_compute_us, responder_compute_us |
| X-Wing KeyGen moved off the critical path, per party, median (µs) | 49.081 | `compute-v5pg/crypto-primitives.csv` | median_ns, Keygen_MLKEM768 + Keygen_X25519 |
| in process, v5-inline: initiator / responder median (µs) | 517.3 / 515.4 | `m4-inprocess-compute-v5pg.csv` | initiator_median_us, responder_median_us (mean of rounds inline-r*) |
| in process, v5-pregen: initiator / responder median (µs) | 459.7 / 459.8 | `m4-inprocess-compute-v5pg.csv` | initiator_median_us, responder_median_us (mean of rounds pregen-r*) |
| in process, inline − pregen: initiator / responder (µs) | 57.6 / 55.6 | `m4-inprocess-compute-v5pg.csv` | initiator_median_us, responder_median_us |
| refill, per key, in process: median / mean (µs) | 51.5 / 57.3 | `m4-inprocess-compute-v5pg.csv` | refill_median_us_per_key, refill_mean_us_per_key |

## Full 5G core path, v5-pregen (A: secondary auth on, B: off; 3 x 100 each)

| Number | Value | Source | Column |
|---|---|---|---|
| successful sessions A / B | 300/300, 300/300 | `fullstack-handshake-v5pg.csv` | status |
| added to PDU session establishment (A − B): median [CI] / mean (ms) | 85.2 [83.2, 87.7] / 93.7 | `fullstack-handshake-v5pg.csv` | t_pdu_ms, A − B |
| secondary authentication at the UE: median [CI] / mean / p95 (ms) | 85.1 [83.5, 86.9] / 95.8 / 151.6 | `fullstack-handshake-v5pg.csv` | t_secauth_ms, A |
| 5G core transport (UE, gNB, AMF, SMF): median [CI] / mean / p95 (ms) | 78.2 [76.6, 80.2] / 88.0 / 142.0 | `fullstack-handshake-v5pg.csv` | t_core_ms, A |
| SMF ↔ UPF relay hop: median [CI] / mean / p95 (ms) | 3.3 [3.3, 3.4] / 4.2 / 9.1 | `fullstack-handshake-v5pg.csv` | t_hop_smf_upf_ms, A |
| RADIUS processing in the UPF relay: median [CI] / mean / p95 (ms) | 1.0 [0.9, 1.0] / 1.3 / 3.0 | `fullstack-handshake-v5pg.csv` | t_relay_proc_ms, A |
| DN-AAA (FreeRADIUS, from the UPF relay): median [CI] / mean / p95 (ms) | 6.6 [6.4, 6.9] / 7.8 / 13.9 | `fullstack-handshake-v5pg.csv` | t_aaa_ms, A |
| UE write of NEXT (before Message3): median [CI] / mean / p95 (ms) | 1.16 [0.96, 1.66] / 1.85 / 3.65 | `fullstack-handshake-v5pg.csv` | ue_store_next_ms, A |
| DN-AAA commit (before Message4): median [CI] / mean / p95 (ms) | 0.71 [0.69, 0.72] / 0.95 / 1.93 | `fullstack-handshake-v5pg.csv` | aaa_commit_ms, A |
| UE promotion (after Message4): median [CI] / mean / p95 (ms) | 0.64 [0.62, 0.65] / 0.92 / 2.32 | `fullstack-handshake-v5pg.csv` | ue_promote_ms, A |
| recovery, Message3 dropped: n, median / mean (ms) | 10, 1424.9 / 1424.3 | `fullstack-recovery-v5pg.csv` | t_recovery_ms |
| recovery, Message4 dropped: n, median / mean (ms) | 10, 101.6 / 104.7 | `fullstack-recovery-v5pg.csv` | t_recovery_ms |
| recovery: sessions not recovered (desync) | 0 | `fullstack-recovery-v5pg.csv` | recovered |

## Storage: durable key records against tmpfs (alternating rounds)

| Number | Value | Source | Column |
|---|---|---|---|
| both flushes: median durable − tmpfs [95% CI] (ms) | 1.06 [1.00, 1.11] | `e2e-storage-flush-v5.csv` | duration_ms, label |
| UE flush (NEXT): median durable − ue_tmpfs [95% CI] (ms) | 0.48 [0.42, 0.53] | `e2e-storage-flush-v5.csv` | duration_ms, label |
| DN-AAA flush (commit): median durable − dn_tmpfs [95% CI] (ms) | 0.65 [0.58, 0.70] | `e2e-storage-flush-v5.csv` | duration_ms, label |

## Next-key pool (live radiusd, v5-pregen)

| Number | Value | Source | Column |
|---|---|---|---|
| 1000 sequential handshakes: keys taken, pool_miss, refill CPU per key (µs) | 1000, 0, 89.6 | `pool-tests-v5pg/seq.pool` | rlm_eap_edhoc pool counters at radiusd stop |
| 100 parallel UEs x 5: keys taken, pool_miss, refill CPU per key (µs) | 501, 0, 264.4 | `pool-tests-v5pg/par.pool` | rlm_eap_edhoc pool counters at radiusd stop |
| 100 parallel UEs: refill thread CPU / share of radiusd CPU | 0.23 s / 1.1 % | `pool-tests-v5pg/par.cpu` | refill_thread_cpu_ticks, radiusd_cpu_ticks |

## Message1 tamper tests T1-T7 (20 each, v5-pregen)

| Number | Value | Source | Column |
|---|---|---|---|
| T1: result at the UE | eap-failure 20/20 | `tamper-v5pg-raw/ue.csv` | column 4 (bench/tamper_analyze.py for the DN-AAA side) |
| T2: result at the UE | eap-failure 20/20 | `tamper-v5pg-raw/ue.csv` | column 4 (bench/tamper_analyze.py for the DN-AAA side) |
| T3: result at the UE | eap-failure 20/20 | `tamper-v5pg-raw/ue.csv` | column 4 (bench/tamper_analyze.py for the DN-AAA side) |
| T4: result at the UE | eap-failure 20/20 | `tamper-v5pg-raw/ue.csv` | column 4 (bench/tamper_analyze.py for the DN-AAA side) |
| T5: result at the UE | eap-failure 20/20 | `tamper-v5pg-raw/ue.csv` | column 4 (bench/tamper_analyze.py for the DN-AAA side) |
| T6: result at the UE | success 20/20 | `tamper-v5pg-raw/ue.csv` | column 4 (bench/tamper_analyze.py for the DN-AAA side) |
| T7: result at the UE | eap-failure 20/20 | `tamper-v5pg-raw/ue.csv` | column 4 (bench/tamper_analyze.py for the DN-AAA side) |
