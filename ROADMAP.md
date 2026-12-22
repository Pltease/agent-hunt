# Roadmap

## v0.1 — rule pipeline (done)

- [x] Project skeleton, LICENSE (MIT + upstream notice), NOTICE, README
- [x] `src/convert.py`: Sigma base rules -> `kind: base`
- [x] `src/convert.py`: Sigma correlation rules -> `kind: correlation`
- [x] Lossless conversion suite (`python tests/run_tests.py`)
- [x] `UPSTREAM.md` pins the upstream commit

## v0.2 — local scanner (done)

- [x] `src/scanner.py`: read a log file, evaluate `kind: base` rules
- [x] Sigma condition expression evaluator (`and` / `or` / `not` / `1 of x_*` /
      `all of x_*` / `all of them`)
- [x] Field modifiers: exact, contains, startswith, endswith, re, exists
- [x] Inputs: nginx access log, JSON-lines events
- [x] Output: text on stdout, `--json findings.json`
- [x] Three sample logs under `examples/`: clean, attack, process events
- [ ] publish the GitHub repository

## v0.3 — sliding-window correlation (done)

- [x] evaluate `kind: correlation` rules over a time window
- [x] `--window` override so an analyst can tune `timespan` without editing rules

## v0.4 — report and ergonomics

- [ ] `src/report.py`: self-contained HTML report (no CDN, no JS framework)
- [ ] `python -m src.scanner --html report.html`
- [ ] README screenshots

## v0.5 — contributions

- [ ] CONTRIBUTING.md with the rule-conversion checklist
- [ ] CI: run `tests/run_tests.py` and fail on `--strict` conversion errors
- [ ] Issue templates: false positive, missed detection, new framework
