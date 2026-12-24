# Tools

One check runs on every rule before it goes into the repo. It catches mistakes early: a typo in a field name, a rule that will not convert, a rule missing its false positives.

## What it checks

| Step | Tool | What it catches |
| --- | --- | --- |
| 1 | `lint_rules.py` | Rules that break the repo's own format: description must start with the tier and say which data it needs, the file name must match the tier, false positives and an ATT&CK tag are required, and every rule must be listed on its question page |
| 2 | `sigma check` | Rules that are not valid Sigma |
| 3 | `sigma convert` to Splunk | Rules that look valid but cannot be turned into a real SIEM query. The output goes to `build/`, which is not kept |

## Run it on your PC

First install the tools once. `sigma-cli` is the Sigma command line, the Splunk backend and Windows pipeline let it convert Windows rules, and `pyyaml` is used by the lint script:

```bash
pip install sigma-cli pySigma-backend-splunk pysigma-pipeline-windows pyyaml
```

Then, from the root of the repo:

```bash
tools/check.sh
```

It ends with `all rules valid and convertible`, or stops at the first problem and names the rule.

## On GitHub

The same check runs automatically on every push, through `.github/workflows/check.yml`. GitHub shows a green tick next to the commit when all rules pass, and a red cross when one fails. It never changes any file.
