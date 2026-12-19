#!/usr/bin/env bash
# Gate 1: build every proof, audit axioms, export differential vectors.
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.elan/bin:$PATH"

echo "== source audit (sorry / admit / axiom) =="
if grep -nE '\bsorry\b|\badmit\b|^\s*axiom\b|^\s*(private |protected )?axiom\b' XmrPtlc/*.lean GenVectors.lean; then
  echo "FAIL: forbidden keyword in Lean sources" >&2; exit 1
fi
echo "clean"

echo "== lake build =="
lake build 2>&1 | tail -3
lake build genvectors 2>&1 | tail -1

echo "== #print axioms =="
THEOREMS=$(grep -hoE '^theorem [A-Za-z_][A-Za-z0-9_]*' XmrPtlc/Proofs.lean | awk '{print $2}')
AUDIT=.lake/AxiomAudit.lean
{ echo "import XmrPtlc"; echo "open XmrPtlc"; for t in $THEOREMS; do echo "#print axioms $t"; done; } > "$AUDIT"
OUT=$(lake env lean "$AUDIT" 2>&1)
rm -f "$AUDIT"
echo "$OUT"
COUNT=$(echo "$THEOREMS" | wc -l | tr -d ' ')
REPORTED=$(echo "$OUT" | grep -cE "depends on axioms|does not depend on any axioms" || true)
if [ "$COUNT" != "$REPORTED" ]; then echo "FAIL: audited $REPORTED of $COUNT theorems" >&2; exit 1; fi
BAD=$(echo "$OUT" | grep -oE "depends on axioms: \[[^]]*\]" | sed -E 's/.*\[(.*)\]/\1/' | tr ',' '\n' \
      | sed 's/ //g' | grep -vE '^(propext|Classical\.choice|Quot\.sound)$' | grep -v '^$' || true)
if [ -n "$BAD" ]; then echo "FAIL: non-standard axioms: $BAD" >&2; exit 1; fi
echo "axioms OK: $COUNT theorems, only propext / Classical.choice / Quot.sound"

echo "== vectors =="
.lake/build/bin/genvectors
