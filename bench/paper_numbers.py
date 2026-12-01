#!/usr/bin/env python3
"""
paper_numbers.py — recompute the evaluation numbers of the paper from the
CSV files in results/ and print them as Markdown tables, each number with its
source file and column (docs/RESULTS.md is this output).

  bench/paper_numbers.py [results-dir]        (default: results/, or $RESULTS)

Confidence intervals: percentile bootstrap, 4000 resamples, 95 %, with a
fresh random.Random(1) for every interval, so each number is reproducible on
its own. p95 = nearest-rank percentile.
"""
import csv
import os
import random
import re
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
R = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("RESULTS", os.path.join(HERE, "..", "results"))
B = 4000


def load(name):
    with open(os.path.join(R, name), newline="") as f:
        return list(csv.DictReader(f))


def text(name):
    with open(os.path.join(R, name)) as f:
        return f.read()


def pct(v, p):
    s = sorted(v)
    return s[min(len(s) - 1, int(p * (len(s) - 1) + 0.5))]


def ci_med(a):
    rng = random.Random(1)
    bs = sorted(statistics.median(rng.choices(a, k=len(a))) for _ in range(B))
    return bs[int(0.025 * B)], bs[int(0.975 * B) - 1]


def ci_diff(a, b):
    rng = random.Random(1)
    bs = sorted(
        statistics.median(rng.choices(a, k=len(a))) - statistics.median(rng.choices(b, k=len(b))) for _ in range(B)
    )
    return statistics.median(a) - statistics.median(b), bs[int(0.025 * B)], bs[int(0.975 * B) - 1]


ROWS = []


def num(section, item, value, source, column):
    ROWS.append((section, item, value, source, column))


def f3(x):
    return f"{x:.3f}"


def harness():
    sec = "Loss-free EAP-over-RADIUS harness (one session, 2 x (20 discarded + 100), alternating)"
    src = "e2e-handshake-v5pg.csv"
    rows = [r for r in load(src) if r["status"] == "PASS"]
    g = {
        "v5-pregen": [r for r in rows if r["method"] == "4" and r["label"].startswith("pregen")],
        "v5-inline": [r for r in rows if r["method"] == "4" and r["label"].startswith("inline")],
        "EAP-TLS Hybrid PQC": [r for r in rows if r["method"] == "6"],
    }
    sel = {
        "v5-pregen": "method 4, label pregen-run*",
        "v5-inline": "method 4, label inline-run*",
        "EAP-TLS Hybrid PQC": "method 6",
    }
    v = {k: [float(r["duration_ms"]) for r in g[k]] for k in g}
    for k in g:
        lo, hi = ci_med(v[k])
        ini = [float(r["initiator_ms"]) for r in g[k]]
        res = [float(r["responder_ms"]) for r in g[k]]
        num(
            sec,
            f"{k}: n, mean / median / p95 (ms)",
            f"{len(v[k])}, {f3(statistics.mean(v[k]))} / {f3(statistics.median(v[k]))} / {f3(pct(v[k], .95))}",
            src,
            f"duration_ms, {sel[k]}",
        )
        num(sec, f"{k}: 95% CI of the median (ms)", f"[{f3(lo)}, {f3(hi)}]", src, f"duration_ms, {sel[k]}")
        num(
            sec,
            f"{k}: UE local / waiting for replies, mean (ms)",
            f"{f3(statistics.mean(ini))} / {f3(statistics.mean(res))}",
            src,
            f"initiator_ms / responder_ms, {sel[k]}",
        )
    for a, b in (("v5-pregen", "v5-inline"), ("EAP-TLS Hybrid PQC", "v5-pregen")):
        x, lo, hi = ci_diff(v[a], v[b])
        num(sec, f"median difference {a} − {b} [95% CI] (ms)", f"{f3(x)} [{f3(lo)}, {f3(hi)}]", src, "duration_ms")
    sizes = {
        (r["msg1_bytes"], r["msg2_bytes"], r["msg3_bytes"], r["msg4_bytes"], r["radius_round_trips"])
        for r in rows
        if r["method"] == "4"
    }
    num(
        sec,
        "v5 Message1-4 (B), RADIUS round trips (pregen and inline)",
        "; ".join(f"{a}/{b}/{c}/{d}, {rt}" for a, b, c, d, rt in sorted(sizes)),
        src,
        "msg1..4_bytes, radius_round_trips",
    )


def methods():
    sec = "All methods, loss-free harness (methods 0-3, 5: one session; 4, 6: e2e-handshake-v5-m4m6.csv)"
    src = "e2e-handshake.csv"
    rows = [r for r in load(src) if r["status"] == "PASS"]
    names = {r["method"]: r["method_name"] for r in rows}
    for m in sorted(names):
        v = [float(r["duration_ms"]) for r in rows if r["method"] == m]
        r0 = next(r for r in rows if r["method"] == m)
        tot = sum(int(r0[f"msg{i}_bytes"]) for i in range(1, 5))
        num(
            sec,
            f"method {m} ({names[m]}): mean / median (ms); bytes; RADIUS RT",
            f"{f3(statistics.mean(v))} / {f3(statistics.median(v))}; {tot}; {r0['radius_round_trips']}",
            src,
            f"duration_ms, msg1..4_bytes, radius_round_trips, method {m}",
        )


def compute():
    sec = "Computation (primitives x operation counts; in-process handshakes)"
    src = "compute-v5pg/handshake-compute-v5pg.csv"
    for r in load(src):
        num(
            sec,
            f"{r['bar']}: initiator / responder (µs)",
            f"{float(r['initiator_compute_us']):.3f} / {float(r['responder_compute_us']):.3f}",
            src,
            "initiator_compute_us, responder_compute_us",
        )
    prim = {r["operation"]: r for r in load("compute-v5pg/crypto-primitives.csv")}
    med = (float(prim["Keygen_MLKEM768"]["median_ns"]) + float(prim["Keygen_X25519"]["median_ns"])) / 1e3
    num(
        sec,
        "X-Wing KeyGen moved off the critical path, per party, median (µs)",
        f"{med:.3f}",
        "compute-v5pg/crypto-primitives.csv",
        "median_ns, Keygen_MLKEM768 + Keygen_X25519",
    )
    src = "m4-inprocess-compute-v5pg.csv"
    rows = load(src)
    g = {k: [r for r in rows if r["label"].startswith(k)] for k in ("inline", "pregen")}
    agg = lambda k, c: statistics.mean(float(r[c]) for r in g[k])
    for k in g:
        num(
            sec,
            f"in process, v5-{k}: initiator / responder median (µs)",
            f"{agg(k, 'initiator_median_us'):.1f} / {agg(k, 'responder_median_us'):.1f}",
            src,
            f"initiator_median_us, responder_median_us (mean of rounds {k}-r*)",
        )
    num(
        sec,
        "in process, inline − pregen: initiator / responder (µs)",
        f"{agg('inline', 'initiator_median_us') - agg('pregen', 'initiator_median_us'):.1f} / "
        f"{agg('inline', 'responder_median_us') - agg('pregen', 'responder_median_us'):.1f}",
        src,
        "initiator_median_us, responder_median_us",
    )
    num(
        sec,
        "refill, per key, in process: median / mean (µs)",
        f"{agg('pregen', 'refill_median_us_per_key'):.1f} / {agg('pregen', 'refill_mean_us_per_key'):.1f}",
        src,
        "refill_median_us_per_key, refill_mean_us_per_key",
    )


def fullstack():
    sec = "Full 5G core path, v5-pregen (A: secondary auth on, B: off; 3 x 100 each)"
    src = "fullstack-handshake-v5pg.csv"
    rows = load(src)
    A = [r for r in rows if r["config"] == "A"]
    Bc = [r for r in rows if r["config"] == "B"]
    okA = [r for r in A if r["status"] == "PASS"]
    okB = [r for r in Bc if r["status"] == "PASS"]
    num(sec, "successful sessions A / B", f"{len(okA)}/{len(A)}, {len(okB)}/{len(Bc)}", src, "status")
    vals = lambda s, k: [float(r[k]) for r in s if r.get(k)]
    a, b = vals(okA, "t_pdu_ms"), vals(okB, "t_pdu_ms")
    x, lo, hi = ci_diff(a, b)
    num(
        sec,
        "added to PDU session establishment (A − B): median [CI] / mean (ms)",
        f"{x:.1f} [{lo:.1f}, {hi:.1f}] / {statistics.mean(a) - statistics.mean(b):.1f}",
        src,
        "t_pdu_ms, A − B",
    )
    seg = (
        ("secondary authentication at the UE", "t_secauth_ms", 1),
        ("5G core transport (UE, gNB, AMF, SMF)", "t_core_ms", 1),
        ("SMF ↔ UPF relay hop", "t_hop_smf_upf_ms", 1),
        ("RADIUS processing in the UPF relay", "t_relay_proc_ms", 1),
        ("DN-AAA (FreeRADIUS, from the UPF relay)", "t_aaa_ms", 1),
        ("UE write of NEXT (before Message3)", "ue_store_next_ms", 2),
        ("DN-AAA commit (before Message4)", "aaa_commit_ms", 2),
        ("UE promotion (after Message4)", "ue_promote_ms", 2),
    )
    for name, k, dp in seg:
        v = vals(okA, k)
        lo, hi = ci_med(v)
        f = lambda z: f"{z:.{dp}f}"
        num(
            sec,
            f"{name}: median [CI] / mean / p95 (ms)",
            f"{f(statistics.median(v))} [{f(lo)}, {f(hi)}] / {f(statistics.mean(v))} / {f(pct(v, .95))}",
            src,
            f"{k}, A",
        )
    src = "fullstack-recovery-v5pg.csv"
    rr = load(src)
    for case, name in (("msg3", "Message3 dropped"), ("msg4", "Message4 dropped")):
        t = [float(r["t_recovery_ms"]) for r in rr if r["case"] == case and r["t_recovery_ms"]]
        num(
            sec,
            f"recovery, {name}: n, median / mean (ms)",
            f"{len(t)}, {statistics.median(t):.1f} / {statistics.mean(t):.1f}",
            src,
            "t_recovery_ms",
        )
    num(sec, "recovery: sessions not recovered (desync)", str(sum(r["recovered"] != "1" for r in rr)), src, "recovered")


def storage():
    sec = "Storage: durable key records against tmpfs (alternating rounds)"
    src = "e2e-storage-flush-v5.csv"
    rows = [r for r in load(src) if r["status"] == "PASS"]
    v = {
        c: [float(r["duration_ms"]) for r in rows if r["label"] == c]
        for c in ("durable", "tmpfs", "ue_tmpfs", "dn_tmpfs")
    }
    for a, b, what in (
        ("durable", "tmpfs", "both flushes"),
        ("durable", "ue_tmpfs", "UE flush (NEXT)"),
        ("durable", "dn_tmpfs", "DN-AAA flush (commit)"),
    ):
        x, lo, hi = ci_diff(v[a], v[b])
        num(sec, f"{what}: median {a} − {b} [95% CI] (ms)", f"{x:.2f} [{lo:.2f}, {hi:.2f}]", src, "duration_ms, label")


def pool():
    sec = "Next-key pool (live radiusd, v5-pregen)"
    d = "pool-tests-v5pg"
    for ph, what in (("seq", "1000 sequential handshakes"), ("par", "100 parallel UEs x 5")):
        m = re.search(
            r"taken (\d+), pool_miss (\d+), inline (\d+), refilled (\d+), refill CPU ([\d.]+) us/key",
            text(f"{d}/{ph}.pool"),
        )
        num(
            sec,
            f"{what}: keys taken, pool_miss, refill CPU per key (µs)",
            f"{m[1]}, {m[2]}, {m[5]}",
            f"{d}/{ph}.pool",
            "rlm_eap_edhoc pool counters at radiusd stop",
        )
    c = dict(kv.split("=") for kv in text(f"{d}/par.cpu").split())
    share = int(c["refill_thread_cpu_ticks"]) / int(c["radiusd_cpu_ticks"]) * 100
    num(
        sec,
        "100 parallel UEs: refill thread CPU / share of radiusd CPU",
        f"{int(c['refill_thread_cpu_ticks']) / int(c['clk_tck']):.2f} s / {share:.1f} %",
        f"{d}/par.cpu",
        "refill_thread_cpu_ticks, radiusd_cpu_ticks",
    )


def tamper():
    sec = "Message1 tamper tests T1-T7 (20 each, v5-pregen)"
    src = "tamper-v5pg-raw/ue.csv"
    res = {}
    with open(os.path.join(R, src)) as f:
        for _, t, _, out, *_ in csv.reader(f):
            res.setdefault(t, []).append(out)
    for t in sorted(res):
        n = len(res[t])
        outs = ", ".join(f"{k} {res[t].count(k)}/{n}" for k in sorted(set(res[t])))
        num(sec, f"{t}: result at the UE", outs, src, "column 4 (bench/tamper_analyze.py for the DN-AAA side)")


def main():
    for fn in (harness, methods, compute, fullstack, storage, pool, tamper):
        fn()
    print("# Paper numbers\n")
    print(
        "Generated by `bench/paper_numbers.py` from `results/`. Bootstrap CIs: 4000 resamples, "
        "95 %, `random.Random(1)` per interval.\n"
    )
    cur = None
    for sec, item, value, src, col in ROWS:
        if sec != cur:
            print(f"\n## {sec}\n\n| Number | Value | Source | Column |\n|---|---|---|---|")
            cur = sec
        print(f"| {item} | {value} | `{src}` | {col} |")


if __name__ == "__main__":
    main()
