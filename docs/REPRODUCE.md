# Reproducing the paper

All commands run from the repository root after the build of the README.
Scripts that change the FreeRADIUS configuration need write access to
`$PREFIX/etc/raddb` (sudo for `/usr/local`, none for a user-owned `PREFIX`);
the harnesses themselves run as the invoking user. Output goes to
`results/` (set `RESULTS=/some/dir` to keep the published files untouched).
Absolute times depend on the host; compare methods only within one session,
as the paper does. Run times are for a 4-vCPU VM.

## Without a 5G core or RADIUS server

| Paper item | Command | Time | Output |
|---|---|---|---|
| Correctness, X-Wing vectors, key records, recovery, next-key pool | `make -C edhoc test` | ~1 min | PASS lines |
| Formal verification (security table, ProVerif output figure) | `proverif/run_all.sh` | ~15 min (3 jobs, 10G each) | `proverif/results/SUMMARY.txt` |
| Primitive costs, computation per method (handshake-computation figure, left; operation-count table) | `bench/crypto_bench results/compute 2000 && python3 bench/compute_tls_hybrid.py results/compute` | ~2 min | `crypto-primitives.csv`, `crypto-breakdown.csv`, `handshake-compute.csv` |
| Computation, v5-pregen vs v5-inline (moved KeyGen, in-process handshakes, refill cost) | `bench/compute_v5pg.sh 3 2000` | ~3 min | `compute-v5pg/`, `m4-inprocess-compute-v5pg.csv` |
| Message sizes, fragments | `python3 bench/edhoc_sizes.py`; `python3 bench/mtu_fragmentation.py results` | seconds | stdout, `mtu-fragmentation.csv` |
| Interoperability of the primitives with pyca/cryptography | `make -C bench interop_vec && python3 bench/interop_check.py results` | seconds | `interop.csv` |
| Fixed-round-trip loss simulation | `python3 bench/lossy_bench.py results` | ~10 min | `lossy-network.csv` |
| EMSK key bootstrapping (bootstrapping figure panels A1, A2, C, D) | `python3 bootstrap/bootstrap_bench.py results` | ~5 min | `bootstrap-*.csv` |
| RTT projection | `python3 bench/rtt_projection.py` | seconds | stdout |
| DN-AAA CPU per rejected message_1 (unknown KeyID, replay, forged ct_B, valid) | `make -C bench dos_bench && bench/dos_bench 10000` | ~1 min | stdout (`--csv`) |
| Alternative parameter sets: primitive timings, sizes, fragments, round trips | `make -C bench params_bench && bench/params_bench 3000`; `python3 bench/edhoc_sizes.py --params` | ~1 min | stdout |
| EAP-TLS with raw public keys (RFC 7250), sizes in process | `make -C bench tls_rpk_sizes` (OpenSSL 3.2 of `bench/tls/build_pqc_tls.sh`), then `bench/tls_rpk_sizes bench/tls/certs-pqc` with the environment of `bench/switch_tls_config.sh hybrid` | seconds | stdout |
| All numbers with sources | `python3 bench/paper_numbers.py > docs/RESULTS.md` | seconds | `docs/RESULTS.md` |
| All figures | `python3 bench/render_figures.py` | ~1 min | `figures/rendered/img_*.png` |

`bench/render_figures.py` runs the cells of `notebook/figures.ipynb` with
`EDHOC_RESULTS=results/`; with the published `results/` the twelve images
are byte-identical to the figures of the paper. The notebook can also be
opened in Jupyter from `notebook/`.

## With the DN-AAA (FreeRADIUS, loopback)

```bash
PREFIX=/usr/local bench/setup_dn_aaa.sh        # fresh key records, radiusd (-f) on UDP 1812
```

| Paper item | Command | Time | Output |
|---|---|---|---|
| Smoke test: 20 handshakes of the proposal, sizes and round trips | `bench/e2e_radius_bench --method 4 --ue-dir $CREDDIR/ue/edhoc-ue --iters 20 --next-keygen pregen` (and `inline`) | seconds | 2424/6097/3756/16 B, 15 RT |
| Loss-free and lossy series, methods 0-6 (latency, communication and loss figures) | `bench/run_series.sh` | ~2 h | `e2e-handshake.csv`, `e2e-lossy.csv` |
| Proposal vs EAP-TLS Hybrid PQC in one session (handshake-computation figure, right) | `bench/v5_harness.sh && python3 bench/merge_v5_handshake.py` | ~10 min | `e2e-handshake-v5-m4m6.csv`, `e2e-handshake.csv` |
| v5-pregen vs v5-inline vs EAP-TLS Hybrid PQC | `bench/v5pg_harness.sh` | ~15 min | `e2e-handshake-v5pg.csv` |
| Stability of methods 0-3 (n = 10,000 per method, pooled) | `bench/e2e_radius_bench --method $m --iters 5000 --loss 0 --csv results/e2e-handshake-highn.csv` for m = 0..3, then 3..0 (two orders), then `python3 bench/stability_0_3.py` | ~1 h | `stability-0-3.csv` |
| Cost of the two `fdatasync` (durable vs tmpfs) | `STORAGE_SUFFIX=-v5 bench/storage_ablation.sh 6 100 flush` (root: tmpfs mounts) | ~20 min | `e2e-storage-flush-v5.csv` |
| Next-key pool: uniqueness, failure, fallback, restart, background CPU | `bench/pool_tests.sh` | ~15 min | `pool-tests-v5pg/` |
| T8 over RADIUS (key substitution: leaked sk_B, rogue ML-DSA key) | `bench/tamper_t8.sh 20` | ~1 min | `t8-radius.txt` |
| EAP-TLS fairness: CA chain vs leaf only (`auto_chain = no`, `--leaf-only`), alternating with the proposal | 4 rounds x 50 per variant, then `python3 bench/tls_fair_analyze.py <dir>` | ~10 min | `tls_fair.csv` |
| Message1 tamper tests T1-T7 | `bench/tamper_tests.sh 20 v5pg && python3 bench/tamper_analyze.py v5pg` | ~5 min | `tamper-v5pg-raw/`, `tamper-v5pg.csv` |

The EAP-TLS Hybrid PQC rows need the toolchain of
`bench/tls/build_pqc_tls.sh` (~30 min) and its certificates
(`bench/tls/make_certs.sh`); `bench/switch_tls_config.sh hybrid|classic`
restarts radiusd with the corresponding configuration.

## Full 5G core path

Needs root (TUN devices of the UPF and the UE), MongoDB with the subscriber
of `open5gs/configure_5gc.sh`, the patched Open5GS and UERANSIM
(`open5gs/apply.sh && open5gs/build.sh`, `ueransim/apply.sh && ueransim/build.sh`)
and the DN-AAA above.

| Paper item | Command | Time | Output |
|---|---|---|---|
| Full-stack table (A: with, B: without secondary authentication, 3 x 100 each), recovery after a lost Message3 / Message4 (10 + 10) | `sudo bench/fullstack_bench.sh 100 3 10`, then `python3 bench/fullstack_analyze.py results/logs-fullstack-v2-<time> v2 -v5pg` | ~1.5 h | `fullstack-handshake-v5pg.csv`, `fullstack-recovery-v5pg.csv`, `fullstack-harness-shared-v5pg.csv` |

UERANSIM's UAC check occasionally bars a CLI request; the driver retries
the session, and a series is repeated until it has 300/300 sessions.

## Kernel and versions of the published run

Kernel 7.0.0-38-generic (Ubuntu 24.04.2 LTS, VM), see `results/pool-tests-v5pg/uname.txt`;
library versions as in the README.
