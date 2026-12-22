# agent-hunt

> Detect AI agents that are attacking your machines — **locally, offline, one command.**

`agent-hunt` runs an open set of AI-agent attack detection rules against logs
you already have on disk. No cloud SIEM account, no Sentinel/Defender
subscription, no rules uploaded anywhere. Point it at a log file, get a ranked
list of findings.

**Topics:** `ai-agent-security` · `ai-agents` · `agentic-attack` ·
`threat-detection` · `detection-rules` · `sigma-rules` · `log-analysis` ·
`blue-team` · `llm-security`

```
python -m src.scanner --log examples/nginx-attack.log --format nginx
python -m src.scanner --log examples/events.jsonl --format jsonl --json findings.json
python -m src.scanner --log examples/cloud-events.jsonl --format jsonl --html report.html
```

## What works today

- `src/convert.py` — converts the upstream Sigma rules (11 base + 3 correlation)
  into agent-hunt's format. No detection logic is changed.
- `src/scanner.py` — evaluates base rules against a log:
  - Sigma condition expressions: `and`, `or`, `not`, `1 of x_*`, `all of x_*`, `all of them`
  - Field modifiers: `exact` (default), `contains`, `startswith`, `endswith`, `re`, `exists`
  - Input formats: nginx access log (`--format nginx`), JSON-lines events (`--format jsonl`)
  - Evaluates `kind: correlation` rules over a sliding time window:
    `event_count` / `value_count`, grouped by `group_by`, `timespan` from the
    rule, threshold from its `condition`. One finding per burst, with the
    event lines and time span that make it up.
  - `--window 30s|10m|1h` overrides the timespan of every correlation rule,
    so you can tune a rule without editing it.
  - Output: readable text, `--json findings.json`, or a self-contained
    `--html report.html` (inline CSS, no JS, no CDN; opens offline).
- `src/report.py` — renders the HTML report (`--html`).
- `examples/` — four sample logs (clean, attack, process events, cloud
  events) used by the tests.
- `CONTRIBUTING.md` — rule-conversion checklist and issue templates.
- CI (`.github/workflows/ci.yml`) runs the test suite and a strict
  re-conversion of the upstream rules.

```
$ python -m src.scanner --log examples/nginx-attack.log --format nginx
4 events scanned, 2 finding(s)

[MEDIUM] AI Assistant Credential or MCP Configuration File Requested From a Web Server
  cs-uri-stem: /.mcp.json
  cs-user-agent: claude-code/2.0.1 (external, cli)

[HIGH] Attack Agent Write Test on a Container Registry
  cs-uri-stem: /v2/library/nginx/manifests/artex-probe
```

Correlation rules fire with a window summary instead of a single log line:

```
$ python -m src.scanner --log examples/cloud-events.jsonl --format jsonl
36 events scanned, 39 finding(s)
...
[HIGH] Burst of EC2 DryRun Calls From One Identity
  rule: 0786eda9-e147-504c-8520-874a7562ee4b
  line: 10
  window: 10 event(s) in 5m, lines 1-10 (10 events)
  span: 2026-12-16T01:00:04Z .. 2026-12-16T01:00:44Z
```

## Why this exists

[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
maintains an excellent rule set for spotting agentic attack frameworks
(ARTEX, PentAGI, HexStrike, Agent Zero, Strix, …) as they run. Those rules are
written for enterprise SIEMs. If you are an individual researcher, a small
team, or you just want to understand what an agent did on your box, you need
a commercial platform to run them.

`agent-hunt` takes the same detection knowledge and makes it something you can
run on a laptop, against a log file, in five minutes.

## What it is not

- Not a new detection methodology. The detection logic belongs to ThreatDefence.
- Not a replacement for a SIEM. It reads files and prints findings.
- Not a scanning tool aimed at live networks. It works on logs you already have.

## Attribution

This project is built on top of
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections),
distributed under the MIT license, Copyright (c) 2026 ThreatDefence Pty Ltd
and contributors. The detection rules under `rules/sigma/` are derived from
that project; see `NOTICE` for exactly what was taken and what was changed.
`agent-hunt`'s own code (the CLI, the converters, the scanner) is new.

## Development

```bash
pip install -r requirements.txt
python -m src.convert --upstream _upstream_sigma --out rules/sigma   # re-convert
python tests/run_tests.py                                            # 19 checks
```

## License

MIT — see `LICENSE`.
