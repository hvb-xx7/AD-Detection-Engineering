#!/usr/bin/env bash
# Runs every rule in this repo against public attack recordings and saves the matches.
# Datasets: EVTX-ATTACK-SAMPLES (evtx) and OTRF Security-Datasets, Windows discovery (json)
# Engine:   Zircolite (runs Sigma rules directly on logs)
# Usage:    tests/run.sh            Results go to tests/results/ (not committed)
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WORK:-$REPO/tests/.work}
OUT=$REPO/tests/results
mkdir -p "$WORK" "$OUT"
cd "$WORK"

[ -d evtx-samples ] || git clone -q --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES evtx-samples
if [ ! -d otrf ]; then
  git clone -q --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets otrf
  git -C otrf sparse-checkout set datasets/atomic/windows/discovery
fi
mkdir -p otrf-json && for z in otrf/datasets/atomic/windows/discovery/host/*.zip; do unzip -oq "$z" -d otrf-json; done
[ -d zircolite ] || { git clone -q --depth 1 https://github.com/wagga40/Zircolite zircolite; python3 -m venv venv; venv/bin/pip install -q ./zircolite; }

rm -rf rules && mkdir rules && find "$REPO" -path '*/rules/*.yml' -not -path '*/tests/*' -exec cp {} rules/ \;

cd zircolite
for p in sysmon windows-audit; do
  ../venv/bin/python -I zircolite.py -e "$WORK/evtx-samples" -r "$WORK/rules" -p $p windows-logsources -o "$OUT/evtx-$p.json" >/dev/null 2>&1
  ../venv/bin/python -I zircolite.py -e "$WORK/otrf-json" -j --unified-db -r "$WORK/rules" -p $p windows-logsources -o "$OUT/otrf-$p.json" >/dev/null 2>&1
done
python3 "$REPO/tests/summary.py" "$OUT"
