#!/usr/bin/env python3
"""
merge_v5_handshake.py — results/e2e-handshake.csv combines two sessions:
methods 0-3 and 5 from run_series.sh, methods 4 and 6 from v5_harness.sh
(e2e-handshake-v5-m4m6.csv, the proposal and EAP-TLS Hybrid PQC measured
alternately in one session). This script replaces the rows of methods 4 and
6 of e2e-handshake.csv by e2e-handshake-v5-m4m6.csv.
"""
import csv
import os

R = os.environ.get("RESULTS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results"))
cur, new = (os.path.join(R, n) for n in ("e2e-handshake.csv", "e2e-handshake-v5-m4m6.csv"))
with open(cur, newline="") as f:
    rd = csv.DictReader(f)
    cols = rd.fieldnames
    keep = [r for r in rd if r["method"] not in ("4", "6")]
with open(new, newline="") as f:
    fresh = list(csv.DictReader(f))
assert {r["method"] for r in fresh} == {"4", "6"}, "expected methods 4 and 6"
rows = sorted(keep + fresh, key=lambda r: (int(r["method"]), r["label"], int(r["iteration"])))
with open(cur, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
print(f"e2e-handshake.csv: {len(keep)} rows kept (methods 0-3, 5), {len(fresh)} from e2e-handshake-v5-m4m6.csv (4, 6)")
