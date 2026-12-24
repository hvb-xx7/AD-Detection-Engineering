#!/usr/bin/env bash
# Runs every rule in this repo against public recordings of real attacks and saves the matches.
#
# Recordings (all public, all on GitHub):
#   EVTX-ATTACK-SAMPLES          sbousseaden/EVTX-ATTACK-SAMPLES
#   EVTX-to-MITRE-Attack         mdecrevoisier/EVTX-to-MITRE-Attack
#   Hayabusa sample evtx         Yamato-Security/hayabusa-sample-evtx
#   SigmaHQ regression data      SigmaHQ/sigma (regression_data)
#   OTRF Security-Datasets       OTRF/Security-Datasets (all Windows atomic datasets)
# Engine: Zircolite (runs Sigma rules directly on logs)
#
# Usage: tests/run.sh       Results go to tests/results/ (not committed)
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=${WORK:-$REPO/tests/.work}
OUT=$REPO/tests/results
mkdir -p "$WORK" "$OUT"
cd "$WORK"

clone() { [ -d "$2" ] || git clone -q --depth 1 "https://github.com/$1" "$2"; }
clone sbousseaden/EVTX-ATTACK-SAMPLES evtx-samples
clone mdecrevoisier/EVTX-to-MITRE-Attack mdecrevoisier
clone Yamato-Security/hayabusa-sample-evtx hayabusa
if [ ! -d sigmahq ]; then
  git clone -q --depth 1 --filter=blob:none --sparse https://github.com/SigmaHQ/sigma sigmahq
  git -C sigmahq sparse-checkout set regression_data
fi
if [ ! -d otrf ]; then
  git clone -q --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets otrf
  git -C otrf sparse-checkout set datasets/atomic/windows
fi
if [ ! -e otrf-json ]; then
  mkdir -p otrf-json
  for z in otrf/datasets/atomic/windows/*/host/*.zip; do unzip -oq "$z" -d otrf-json || true; done
  rm -rf otrf-json/__MACOSX
fi
[ -d zircolite ] || { git clone -q --depth 1 https://github.com/wagga40/Zircolite zircolite; python3 -m venv venv; venv/bin/pip install -q ./zircolite; }

# Rules: every rule of the repo, plus the decoy rule with the decoy GUID used in the mdecrevoisier honeypot recording
rm -rf rules && mkdir rules && find "$REPO" -path '*/rules/*.yml' -not -path '*/tests/*' -exec cp {} rules/ \;
sed -i 's/00000000-0000-0000-0000-000000000000/259162f1-58e4-4ee9-9b9c-2baf2a03d376/' rules/t1-decoy-object-read-4662.yml

cd zircolite
Z="../venv/bin/python -I zircolite.py"
for p in sysmon windows-audit; do
  for d in evtx-samples mdecrevoisier hayabusa sigmahq/regression_data; do
    $Z -e "$WORK/$d" -r "$WORK/rules" -p $p windows-logsources -o "$OUT/$(basename "$d")-$p.json" >/dev/null 2>&1
  done
  $Z -e "$WORK/otrf-json" -j --unified-db -r "$WORK/rules" -p $p windows-logsources -o "$OUT/otrf-$p.json" >/dev/null 2>&1
done
python3 "$REPO/tests/summary.py" "$OUT"
