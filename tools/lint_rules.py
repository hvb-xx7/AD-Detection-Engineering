#!/usr/bin/env python3
"""Checks every Sigma rule against the house rules of this repo.

Each rule must:
  - start its description with "Tier 1.", "Tier 2." or "Tier 3."
  - have a file name that starts with the same tier (t1-, t2-, t3-)
  - name the data it needs in the description ("Data: ...")
  - list false positives, a level, and at least one attack.* tag
  - be linked from the README of its question folder

Usage: python3 tools/lint_rules.py
"""
import pathlib, re, sys
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
errors = []

for rule in sorted(ROOT.glob("0[0-9]-*/**/rules/*.yml")):
    rel = rule.relative_to(ROOT)
    data = yaml.safe_load(rule.read_text())
    desc = data.get("description", "")
    m = re.match(r"Tier ([123])\.", desc)
    if not m:
        errors.append(f"{rel}: description must start with 'Tier 1.', 'Tier 2.' or 'Tier 3.'")
    elif not rule.name.startswith(f"t{m.group(1)}-"):
        errors.append(f"{rel}: file name must start with t{m.group(1)}-")
    if "Data:" not in desc:
        errors.append(f"{rel}: description must say what data is needed ('Data: ...')")
    for key in ("id", "title", "falsepositives", "level", "logsource", "detection"):
        if key not in data:
            errors.append(f"{rel}: missing '{key}'")
    if not any(str(t).startswith("attack.") for t in data.get("tags", [])):
        errors.append(f"{rel}: needs at least one attack.* tag")
    readme = rule.parent.parent / "README.md"
    if not readme.exists() or rule.name not in readme.read_text():
        errors.append(f"{rel}: not linked from {readme.relative_to(ROOT)}")

for e in errors:
    print(e)
print(f"{len(errors)} problem(s)")
sys.exit(1 if errors else 0)
