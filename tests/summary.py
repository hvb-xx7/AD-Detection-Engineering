#!/usr/bin/env python3
"""Prints which rule fired on which recording, from the Zircolite results."""
import json, pathlib, sys
from collections import defaultdict

out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "tests/results")
hits = defaultdict(set)
for f in sorted(out.glob("*.json")):
    for rule in json.loads(f.read_text() or "[]"):
        for m in rule["matches"]:
            hits[rule["title"]].add(m.get("OriginalLogfile", "?"))
for title in sorted(hits):
    print(f"{title}  ({len(hits[title])} recordings)")
    for log in sorted(hits[title]):
        print(f"    {log}")
