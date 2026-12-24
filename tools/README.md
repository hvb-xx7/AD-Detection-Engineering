# Tools

| Tool | What it does |
| --- | --- |
| `lint_rules.py` | Checks the house rules: tier at the start of the description, matching file name, "Data:" line, false positives, ATT&CK tag, and that each rule is linked from its question page |
| `check.sh` | Runs the lint, validates every rule with sigma-cli, and converts each one to Splunk to prove it converts. Output goes to `build/`, which is not committed |

```bash
pip install sigma-cli pySigma-backend-splunk pysigma-pipeline-windows pyyaml
tools/check.sh
```

The same check runs in GitHub Actions on every push.
