#!/usr/bin/env bash
# compare_summary.sh A B — compare two ProVerif summaries (run_all.sh) by
# model, query and result, ignoring time and memory. Exit 0 if identical.
set -u
norm() { awk '/^edhoc|^eaptls/{m=$1} /^  q[0-9]/{ $2=""; $3=""; print m, $0 }' "$1" | tr -s ' '; }
if diff <(norm "$1") <(norm "$2"); then echo "identical results ($(norm "$1" | wc -l) queries)"; else exit 1; fi
