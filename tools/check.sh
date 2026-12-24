#!/usr/bin/env bash
# 1. Checks the house rules (tools/lint_rules.py)
# 2. Validates each rule with sigma-cli
# 3. Converts each rule to Splunk as a proof that it converts. Output goes to build/ (not committed).
# Usage: tools/check.sh      Needs: pip install sigma-cli pySigma-backend-splunk pysigma-pipeline-windows pyyaml
set -euo pipefail
SIGMA=${SIGMA:-sigma}
"${PYTHON:-python3}" tools/lint_rules.py
mkdir -p build
find . -path ./build -prune -o -path '*/rules/*.yml' -print | sort | while read -r rule; do
  if [ "${SIGMA_CHECK:-1}" = "1" ]; then "$SIGMA" check "$rule" >/dev/null; fi
  out="build/$(basename "${rule%.yml}").spl"
  "$SIGMA" convert -t splunk -p splunk_windows "$rule" > "$out" 2>/dev/null || { echo "FAILED to convert $rule"; exit 1; }
done
echo "all rules valid and convertible"
