# Upstream pin

| Field | Value |
| --- | --- |
| Repository | https://github.com/ThreatDefence/agentic-attack-detections |
| Commit | `093444bd19d47a5a67033aa00006c108be46ece2` |
| Commit date | 2026-12-13 |
| Commit subject | ARTEX: recheck against 0.7.x, sandbox host signals, new console hashes (#136) |
| License | MIT, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors |
| Paths imported | `behaviors/sigma/**` |
| Last converted | 2026-12-14 |

## What was imported

| Upstream kind | Count | Becomes in agent-hunt |
| --- | --- | --- |
| Base rule (`detection:`) | 11 | `kind: base` |
| Correlation rule (`correlation:`) | 3 | `kind: correlation` |
| **Total** | **14** | |

## How to refresh

```bash
# 1. fetch the upstream Sigma tree at a new commit into _upstream_sigma/
# 2. record the new commit in this file
# 3. convert
python -m src.convert --upstream _upstream_sigma --out rules/sigma --report _convert_report.json

# 4. run the tests; the suite fails if anything is unreachable or unparsable
python -m pytest -q
```

The conversion must stay lossless for the detection logic. If a new upstream
rule uses a Sigma feature the converter cannot express, `--strict` fails the
build and the feature is reported in the conversion report — it is never
silently dropped.
