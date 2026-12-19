#!/usr/bin/env python3
"""E2E session of the EAP-TLS fairness check: the proposal against EAP-TLS Hybrid PQC and EAP-TLS
Classic, each with the CA certificate sent (OpenSSL's automatic chain) and
leaf only. One CSV per variant (proposal.csv, hybrid-auto.csv, hybrid-leaf.csv,
classic-auto.csv, classic-leaf.csv), written by alternating blocks in one
session. Prints per variant: n, mean, median, sizes, fragments, round trips,
the projection to a 10 ms SMF--DN-AAA round-trip time (T + n_RT x 10 ms, from
the mean and from the median), and the bootstrap 95 % CI of the median
difference to the proposal; writes tls_fair.csv.

    tls_fair_analyze.py <session dir> [out.csv]
"""
import csv
import os
import random
import statistics
import sys

D = sys.argv[1]
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(D, "tls_fair.csv")
VARIANTS = [
    ("proposal", "Proposal (pregen)"),
    ("hybrid-auto", "EAP-TLS Hybrid PQC (CA chain)"),
    ("hybrid-leaf", "EAP-TLS Hybrid PQC (leaf)"),
    ("classic-auto", "EAP-TLS Classic (CA chain)"),
    ("classic-leaf", "EAP-TLS Classic (leaf)"),
]
RTT = 10.0
B = 10000
random.seed(34)


def load(v):
    with open(os.path.join(D, v + ".csv"), newline="") as f:
        return [r for r in csv.DictReader(f)]


def boot_median_diff(a, b):
    """95 % percentile bootstrap CI of median(b) - median(a)."""
    d = []
    for _ in range(B):
        sa = [random.choice(a) for _ in a]
        sb = [random.choice(b) for _ in b]
        d.append(statistics.median(sb) - statistics.median(sa))
    d.sort()
    return d[int(0.025 * B)], d[int(0.975 * B)]


rows = {v: load(v) for v, _ in VARIANTS}
prop = [float(r["duration_ms"]) for r in rows["proposal"] if r["status"] == "PASS"]
out = []
print(
    f"{'variant':<32} {'n':>4} {'mean':>7} {'median':>7} {'bytes 1/2/3/4':>24} {'frags':>10} {'RT':>3} "
    f"{'@10ms mean':>10} {'@10ms med':>10}  median diff to proposal [95% CI]"
)
for v, name in VARIANTS:
    rs = rows[v]
    ok = [r for r in rs if r["status"] == "PASS"]
    t = [float(r["duration_ms"]) for r in ok]
    r0 = ok[0]
    sizes = [int(r0[f"msg{i}_bytes"]) for i in range(1, 5)]
    frags = [int(r0[f"msg{i}_frags"]) for i in range(1, 5)]
    rt = int(r0["radius_round_trips"])
    mean, med = statistics.mean(t), statistics.median(t)
    if v == "proposal":
        diff, lo, hi = 0.0, 0.0, 0.0
    else:
        diff = med - statistics.median(prop)
        lo, hi = boot_median_diff(prop, t)
    print(
        f"{name:<32} {len(t):>4} {mean:7.3f} {med:7.3f} {'/'.join(map(str, sizes)):>24} "
        f"{'/'.join(map(str, frags)):>10} {rt:>3} {mean + rt * RTT:10.1f} {med + rt * RTT:10.1f}  "
        + ("—" if v == "proposal" else f"{diff:+.3f} ms [{lo:+.3f}, {hi:+.3f}]")
    )
    out.append(
        {
            "variant": v,
            "name": name,
            "n": len(t),
            "n_fail": len(rs) - len(ok),
            "mean_ms": f"{mean:.3f}",
            "median_ms": f"{med:.3f}",
            "initiator_mean_ms": f"{statistics.mean(float(r['initiator_ms']) for r in ok):.3f}",
            "responder_mean_ms": f"{statistics.mean(float(r['responder_ms']) for r in ok):.3f}",
            "msg1_bytes": sizes[0],
            "msg2_bytes": sizes[1],
            "msg3_bytes": sizes[2],
            "msg4_bytes": sizes[3],
            "total_bytes": sum(sizes),
            "msg1_frags": frags[0],
            "msg2_frags": frags[1],
            "msg3_frags": frags[2],
            "msg4_frags": frags[3],
            "round_trips": rt,
            "proj_10ms_mean_ms": f"{mean + rt * RTT:.1f}",
            "proj_10ms_median_ms": f"{med + rt * RTT:.1f}",
            "median_diff_vs_proposal_ms": f"{diff:.3f}",
            "ci95_lo_ms": f"{lo:.3f}",
            "ci95_hi_ms": f"{hi:.3f}",
        }
    )
with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(out[0]))
    w.writeheader()
    w.writerows(out)
print("written", OUT)
