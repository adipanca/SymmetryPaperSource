#!/usr/bin/env python3
"""
render_figures.py — run the code cells of the notebook in a scratch
directory (headless matplotlib) and copy the figures of the paper to
figures/rendered/img_<name>.png (or OUTDIR).

usage: render_figures.py [workdir] [paper-image ...]    (default: all figures)
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
NB = os.path.join(ROOT, "notebook", "figures.ipynb")
PAPER = os.environ.get("OUTDIR", os.path.join(ROOT, "figures", "rendered"))
FIGS = {  # produced file (relative to the workdir) -> paper image
    "handshake_computation_grouped.png": "img_handshake_computation_grouped.png",
    "communication_breakdown_methods.png": "img_communication_breakdown_methods.png",
    "combined_mean_latency_loss.png": "img_combined_mean_latency_loss.png",
    "combined_mean_retransmissions.png": "img_combined_mean_retransmissions.png",
    "combined_95th_percentile_latency_loss.png": "img_combined_95th_percentile_latency_loss.png",
    "combined_success_rate_heatmap.png": "img_combined_success_rate_heatmap.png",
    "output/A1_primitive_mean.png": "img_A1_primitive_mean.png",
    "output/A2_compute_breakdown.png": "img_A2_compute_breakdown.png",
    "output/C_throughput.png": "img_C_throughput.png",
    "output/D_baseline_comparison.png": "img_D_baseline_comparison.png",
    "handshake_computation_grouped_v5pg.png": "img_handshake_computation_grouped_v5pg.png",
    "output/D_baseline_comparison_v5pg.png": "img_D_baseline_comparison_v5pg.png",
}
RESULTS = os.environ.get("RESULTS", os.path.join(ROOT, "results"))

work = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="nbrun-")
os.makedirs(work, exist_ok=True)
cells = [c for c in json.load(open(NB))["cells"] if c["cell_type"] == "code"]
env = dict(os.environ, MPLBACKEND="Agg", EDHOC_RESULTS=RESULTS)  # cells that read result files
for i, c in enumerate(cells):
    path = os.path.join(work, f"cell{i}.py")
    with open(path, "w") as f:
        f.write("".join(c["source"]))
    with open(path + ".log", "w") as log:
        rc = subprocess.run([sys.executable, path], cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
    if rc != 0:
        sys.exit(f"cell {i} failed, see {path}.log")
os.makedirs(PAPER, exist_ok=True)
only = sys.argv[2:]
assert all(o in FIGS.values() for o in only), only
copied = 0
for src, dst in FIGS.items():
    if not only or dst in only:
        shutil.copy(os.path.join(work, src), os.path.join(PAPER, dst))
        copied += 1
print(f"rendered {len(cells)} cells in {work}; copied {copied} figures to {PAPER}")
