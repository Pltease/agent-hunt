# Contributing to agent-hunt

Thanks for wanting to help. There are two main ways to contribute:
improving the **rules** (the detection knowledge) and improving the **code**
(the converter and the local scanner).

## Development setup

```bash
pip install -r requirements.txt
python tests/run_tests.py
```

PyYAML is the only runtime dependency. The suite is a plain Python script
with no test runner required.

## Rule-conversion checklist

Rules under `rules/sigma/` are **generated** from the upstream
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
repository. Do not hand-edit files in `rules/sigma/` — edit the upstream
rule and re-convert.

1. Fetch the upstream Sigma tree into `_upstream_sigma/` at the new commit.
2. Record the commit in `UPSTREAM.md` (SHA, date, subject, last converted).
3. Re-convert:

   ```bash
   python -m src.convert --upstream _upstream_sigma --out rules/sigma --strict
   ```

4. Review the diff under `rules/sigma/`. Upstream renames or retirements must
   be mirrored.
5. Run the suite; every check must pass.

What the converter must preserve (it is lossless for detection logic):

- every base rule's selections, alternatives, field, modifier and values;
- every rule's `id`, `title`, `description`, `level`, `tags`, `source`;
- correlation rules: `type`, `rules`, `group_by`, `timespan_seconds` and the
  condition dict (`gte`/`gt`/`lte`/`lt`, `field`).

What is **not** silently dropped:

- an unknown top-level key refuses the rule (add it to `SUPPORTED_TOP_KEYS`
  if it is genuinely safe to carry);
- an unsupported modifier, a `fieldref`/`cidr` use or an unreadable
  `timespan` is reported as a warning;
- `--strict` exits non-zero if any rule failed to convert, so CI catches it.

If a new upstream rule needs a Sigma feature the scanner cannot evaluate yet,
say so in the PR instead of weakening the rule.

## Code checklist

- `src/convert.py` — Sigma -> agent-hunt rule conversion.
- `src/scanner.py` — log readers, condition evaluator, base matching,
  sliding-window correlation, text/JSON output.
- `src/report.py` — self-contained HTML report (inline CSS, no JS, no CDN;
  every dynamic value escaped).
- `tests/run_tests.py` — add a check for every behaviour you change.

Keep the report self-contained: no external URLs, scripts or fonts. Keep the
scanner's public helpers (`scan`, `load_rules`, `load_correlation_rules`,
`render_text`) importable and covered.

## Reporting a false positive or missed detection

Open an issue using the templates in `.github/ISSUE_TEMPLATE/`:

- **False positive** — attach the rule id/title and a redacted log line.
- **Missed detection** — attach the log shape (field names, sample values)
  and the behaviour you expected to be caught.
- **New framework** — describe the attack framework and any public
  write-ups; rule authors can turn it into Sigma.

Never paste real credentials or full production logs; redact them first.
