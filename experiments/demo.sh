#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
PYTHON=${PYTHON:-python3}
OUT=${1:-data/demo}
if [[ -e "$OUT" ]]; then echo "Choose a new output directory: $OUT" >&2; exit 2; fi
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
"$PYTHON" experiments/generate_ssh_data.py --out "$OUT/data" --seed 42
"$PYTHON" ml/ssh_model.py train --allow-synthetic --train-file "$OUT/data/train_initial.csv" --validation-file "$OUT/data/validation.csv" --store "$OUT/models"
"$PYTHON" ml/ssh_model.py promote --version v0001 --store "$OUT/models"
"$PYTHON" ml/ssh_model.py update --allow-synthetic --feedback-file "$OUT/data/update_1.csv" --store "$OUT/models"
APPROVED=$("$PYTHON" - "$OUT/models/versions/v0002.json" <<'PYCODE'
import json, sys
with open(sys.argv[1]) as f:
    approved = json.load(f)['approved']
if not isinstance(approved, bool):
    raise ValueError('Invalid candidate approval flag')
print('yes' if approved else 'no')
PYCODE
)
if [[ "$APPROVED" == yes ]]; then
  "$PYTHON" ml/ssh_model.py promote --version v0002 --store "$OUT/models"
  "$PYTHON" ml/ssh_model.py rollback --version v0001 --store "$OUT/models"
else
  echo "Candidate rejected by the validation gate; active model remains v0001. Rollback skipped."
fi
"$PYTHON" ml/ssh_model.py status --store "$OUT/models"
echo "Demo complete: $OUT"
