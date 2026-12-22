"""Self-contained checks for the Sigma -> agent-hunt converter.

No third-party test runner is required, which matters on machines where the
Harness sandbox blocks pip's temporary-directory handling:

    python tests/run_tests.py

Every assertion below maps to one claim in README/UPSTREAM.md. If pip and
pytest are available, the same file is also a normal pytest module.
"""

from __future__ import annotations

import sys
import textwrap
import shutil
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from src.convert import convert_rule, parse_timespan, split_field_key  # noqa: E402

UPSTREAM = REPO_ROOT / "_upstream_sigma"
CONVERTED = REPO_ROOT / "rules" / "sigma"

try:  # PyYAML is a hard dependency of the converter itself
    import yaml
except ImportError as exc:  # pragma: no cover
    raise SystemExit(f"PyYAML is required: {exc}") from exc

BASE_RULE = textwrap.dedent(
    r"""
    title: Example base rule
    id: 11111111-2222-3333-4444-555555555555
    status: experimental
    description: One line about the rule.
    tags:
      - attack.t1059
    logsource:
      category: process_creation
    detection:
      selection_tool:
        Image|endswith:
          - '/nmap'
          - '\nmap.exe'
      selection_agent:
        - ParentImage|contains:
            - '/zsh'
            - '/bash'
        - ParentImage|endswith: '/node'
      condition: selection_tool and (selection_agent)
    falsepositives:
      - Testing
    level: medium
    """
).strip()


CORRELATION_RULE = textwrap.dedent(
    """
    title: Example correlation rule
    id: 66666666-7777-8888-9999-000000000000
    status: experimental
    description: Count-based rule.
    tags:
      - attack.discovery
    correlation:
      type: value_count
      rules:
        - 11111111-2222-3333-4444-555555555555
      group-by:
        - userIdentity.arn
      timespan: 10m
      condition:
        gte: 15
        field: eventName
    level: high
    """
).strip()


FAILURES: list[str] = []


def check(name: str, fn) -> None:
    try:
        fn()
    except Exception:  # noqa: BLE001 - a test runner reports, it does not crash
        FAILURES.append(f"{name}\n{traceback.format_exc()}")
        print(f"FAIL {name}")
    else:
        print(f"ok   {name}")


def write_rule(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / name
    target.write_text(body, encoding="utf-8")
    return target


def test_split_field_key() -> None:
    assert split_field_key("Image|endswith") == ("Image", ["endswith"])
    assert split_field_key("CommandLine") == ("CommandLine", [])


def test_parse_timespan() -> None:
    assert parse_timespan("10m") == 600
    assert parse_timespan("1h") == 3600
    assert parse_timespan("30s") == 30
    assert parse_timespan(120) == 120
    assert parse_timespan("bogus") is None


def test_base_rule_is_lossless(tmp_path: Path) -> None:
    result = convert_rule(write_rule(tmp_path, "base.yml", BASE_RULE), "test-source")
    assert result.error is None, result.error
    rule = result.rule
    assert rule["kind"] == "base"
    assert rule["source"] == "test-source"

    selections = {sel["name"]: sel for sel in rule["detection"]["selections"]}
    assert set(selections) == {"selection_tool", "selection_agent"}

    tool_alt = selections["selection_tool"]["alternatives"]
    assert len(tool_alt) == 1
    assert tool_alt[0][0]["field"] == "Image"
    assert tool_alt[0][0]["modifier"] == "endswith"
    assert tool_alt[0][0]["values"] == ["/nmap", "\\nmap.exe"]

    agent_alts = selections["selection_agent"]["alternatives"]
    assert len(agent_alts) == 2, "a list of mappings means any-of and must keep both"
    assert agent_alts[0][0]["modifier"] == "contains"
    assert agent_alts[1][0]["modifier"] == "endswith"

    assert rule["detection"]["condition"] == "selection_tool and (selection_agent)"


def test_correlation_rule_is_preserved(tmp_path: Path) -> None:
    result = convert_rule(write_rule(tmp_path, "corr.yml", CORRELATION_RULE), "test-source")
    assert result.error is None, result.error
    rule = result.rule
    assert rule["kind"] == "correlation"
    correlation = rule["correlation"]
    assert correlation["type"] == "value_count"
    assert correlation["rules"] == ["11111111-2222-3333-4444-555555555555"]
    assert correlation["group_by"] == ["userIdentity.arn"]
    assert correlation["timespan_seconds"] == 600
    assert correlation["condition"] == {"gte": 15, "field": "eventName"}


def test_unknown_top_level_key_is_reported(tmp_path: Path) -> None:
    result = convert_rule(write_rule(tmp_path, "bad.yml", BASE_RULE + "\nnonsense_key: 1\n"), "test-source")
    assert result.rule is None, "must refuse rather than silently drop the key"
    assert "nonsense_key" in (result.error or "")


def test_every_upstream_rule_converts() -> None:
    if not UPSTREAM.is_dir():
        print("     (skipped: _upstream_sigma/ not present)")
        return
    failures = []
    total = 0
    for path in sorted(UPSTREAM.rglob("*.yml")):
        total += 1
        result = convert_rule(path, "test-source")
        if result.rule is None:
            failures.append((str(path.relative_to(UPSTREAM)), result.error))
    assert total > 0, "expected at least one upstream rule"
    assert failures == [], failures


def test_converted_output_is_well_formed() -> None:
    if not CONVERTED.is_dir():
        print("     (skipped: rules/sigma/ not generated)")
        return
    produced = sorted(CONVERTED.rglob("*.rule.yml"))
    assert produced, "run: python -m src.convert --upstream _upstream_sigma --out rules/sigma"
    kinds = {"base": 0, "correlation": 0}
    for path in produced:
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert parsed["kind"] in kinds, path
        kinds[parsed["kind"]] += 1
        assert parsed["source"], path
        if parsed["kind"] == "base":
            assert parsed["detection"]["selections"], path
            assert parsed["detection"]["condition"], path
        else:
            assert parsed["correlation"]["rules"], path
    assert kinds["base"] + kinds["correlation"] == len(produced)




def test_condition_evaluator() -> None:
    from src.scanner import eval_condition

    cases = [
        ("selection", {"selection": True}, True),
        ("selection", {"selection": False}, False),
        ("a and b", {"a": True, "b": True}, True),
        ("a and b", {"a": True, "b": False}, False),
        ("a or b", {"a": False, "b": True}, True),
        ("not a", {"a": False}, True),
        (
            "settings and not 1 of filter_*",
            {"settings": True, "filter_name": True, "filter_folder": False},
            False,
        ),
        (
            "settings and not 1 of filter_*",
            {"settings": True, "filter_name": False, "filter_folder": False},
            True,
        ),
        ("all of selection_*", {"selection_ua": True, "selection_host": True}, True),
        ("all of selection_*", {"selection_ua": True, "selection_host": False}, False),
        (
            "(a or (b and c)) and 1 of agent_*",
            {"a": True, "agent_shell": True},
            True,
        ),
        (
            "(a or (b and c)) and 1 of agent_*",
            {"a": True, "agent_shell": False},
            False,
        ),
    ]
    for expression, values, expected in cases:
        assert eval_condition(expression, values) == expected, expression


def test_scanner_on_sample_logs() -> None:
    from src.scanner import load_rules, read_log, scan

    rules = load_rules(REPO_ROOT / "rules")
    assert rules, "no base rules loaded"

    attack = list(read_log(REPO_ROOT / "examples" / "nginx-attack.log", "nginx"))
    findings = scan(attack, rules)
    titles = {f.title for f in findings}
    assert "AI Assistant Credential or MCP Configuration File Requested From a Web Server" in titles
    assert "Attack Agent Write Test on a Container Registry" in titles

    clean = list(read_log(REPO_ROOT / "examples" / "nginx-clean.log", "nginx"))
    assert scan(clean, rules) == [], "clean log must not produce findings"

    jsonl = list(read_log(REPO_ROOT / "examples" / "events.jsonl", "jsonl"))
    jsonl_titles = {f.title for f in scan(jsonl, rules)}
    assert "AI Agent CLI Starts an Attack Tool" in jsonl_titles
    assert "AI Assistant or Editor Settings Written by Another Process on Linux" in jsonl_titles


def test_parse_window() -> None:
    from src.scanner import parse_window

    assert parse_window("30s") == 30
    assert parse_window("10m") == 600
    assert parse_window("1h") == 3600
    assert parse_window(120) == 120
    for bad in ("", "bogus", "0s", "-5s"):
        try:
            parse_window(bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} must be rejected")


def test_timestamps() -> None:
    from src.scanner import Event, parse_timestamp

    assert parse_timestamp("2026-12-16T01:00:04Z") == parse_timestamp("2026-12-16T09:00:04+08:00")
    assert parse_timestamp("16/Dec/2026:01:00:04 +0800") == parse_timestamp("2026-12-15T17:00:04Z")
    assert parse_timestamp("2026-12-16 01:00:04") == parse_timestamp("2026-12-16T01:00:04Z")
    assert parse_timestamp(1765846804) == 1765846804.0
    assert parse_timestamp("not a time") is None

    event = Event({"nested": {"time": "2026-12-16T01:00:04Z"}})
    assert event.timestamp() == parse_timestamp("2026-12-16T01:00:04Z")
    assert Event({"no": "time"}).timestamp() is None


def test_correlation_condition() -> None:
    from src.scanner import ConditionError, parse_correlation_condition

    node = parse_correlation_condition({"gte": 15, "field": "eventName"})
    assert node.evaluate(15, {}) is True
    assert node.evaluate(14, {}) is False
    assert parse_correlation_condition({"gt": 4}).evaluate(5, {}) is True
    assert parse_correlation_condition({"gt": 4}).evaluate(4, {}) is False
    assert parse_correlation_condition({"lte": 2}).evaluate(2, {}) is True
    assert parse_correlation_condition("count() > 3").evaluate(4, {}) is True
    assert parse_correlation_condition("count() > 3").evaluate(3, {}) is False
    assert parse_correlation_condition("count() >= 2 and count() < 5").evaluate(4, {}) is True
    assert parse_correlation_condition("count() >= 2 and count() < 5").evaluate(5, {}) is False
    try:
        parse_correlation_condition({"bogus": 1})
    except ConditionError:
        pass
    else:
        raise AssertionError("a condition without comparator must be rejected")


# A converted-format base rule (what rules/sigma/*.rule.yml looks like). The
# converter fixture above uses upstream Sigma syntax, which the scanner does
# not read; correlation source ids must reference this converted shape.
SCANNER_BASE_RULE = textwrap.dedent(
    """
    id: 11111111-2222-3333-4444-555555555555
    kind: base
    title: Test base rule
    description: test
    level: informational
    status: experimental
    tags: []
    logsource:
      category: process_creation
    source: test
    detection:
      selections:
        - name: selection
          alternatives:
            - - field: Image
                modifier: endswith
                values: ["/nmap"]
            - - field: errorCode
                modifier: exact
                values: ["AccessDenied"]
      condition: selection
    """
)


def _scan_with_correlation(events_lines, rule_body: str, tmp_path: Path, window=None):
    import json as _json

    from src.scanner import Event, load_correlation_rules, load_rules, scan

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    write_rule(rules_dir, "base.rule.yml", SCANNER_BASE_RULE)
    write_rule(rules_dir, "corr.rule.yml", rule_body)
    events = [Event(_json.loads(line), number) for number, line in enumerate(events_lines, 1)]
    return scan(events, load_rules(rules_dir), correlation_rules=load_correlation_rules(rules_dir), window=window)


def _corr_rule(timespan_seconds: int = 300, threshold: int = 3) -> str:
    return textwrap.dedent(
        f"""
        title: Test burst
        id: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
        kind: correlation
        description: test
        tags: []
        source: test
        correlation:
          type: event_count
          rules:
            - 11111111-2222-3333-4444-555555555555
          group_by:
            - user
          timespan_seconds: {timespan_seconds}
          condition:
            gte: {threshold}
        level: high
        """
    )


def _event(minute: int, second: int = 0, user: str = "alice") -> str:
    import json as _json

    return _json.dumps(
        {
            "time": f"2026-12-16T01:{minute:02d}:{second:02d}Z",
            "logsource": {"category": "process_creation"},
            "Image": "/usr/bin/nmap",
            "ParentImage": "/usr/bin/node",
            "ParentCommandLine": "node /home/u/.npm/_npx/x/codex.js run",
            "CommandLine": "nmap -sV 10.0.0.0/24",
            "user": user,
        }
    )


def test_sliding_window_correlation(tmp_path: Path) -> None:
    # three events inside one window -> one correlation finding
    findings = _scan_with_correlation(
        [_event(0, 0), _event(0, 10), _event(0, 20)], _corr_rule(), tmp_path
    )
    corr = [f for f in findings if f.kind == "correlation"]
    assert len(corr) == 1, corr
    assert corr[0].window["count"] == 3
    assert corr[0].event_lines == [1, 2, 3]

    # the same three events spread wider than the window -> no correlation finding
    # (events at 0s, 30s, 70s: the oldest leaves the 60s window before the third)
    findings = _scan_with_correlation(
        [_event(0, 0), _event(0, 30), _event(1, 10)], _corr_rule(60), tmp_path
    )
    assert [f for f in findings if f.kind == "correlation"] == []

    # the window slides: events at 0s, 40s, 80s, 120s are each 40s apart,
    # so with a 60s window no three of them ever co-exist
    findings = _scan_with_correlation(
        [_event(0, 0), _event(0, 40), _event(1, 20), _event(2, 0)], _corr_rule(60), tmp_path
    )
    assert [f for f in findings if f.kind == "correlation"] == []

    # boundary: with a 60s window, events at 0s and 60s are in the same window
    findings = _scan_with_correlation(
        [_event(0, 0), _event(0, 30), _event(1, 0)], _corr_rule(60), tmp_path
    )
    corr = [f for f in findings if f.kind == "correlation"]
    assert len(corr) == 1 and corr[0].window["count"] == 3

    # window override shrinks the window so the burst no longer fires
    findings = _scan_with_correlation(
        [_event(0, 0), _event(0, 10), _event(0, 20)], _corr_rule(300), tmp_path, window=10
    )
    assert [f for f in findings if f.kind == "correlation"] == []


def test_correlation_groups_and_rounds(tmp_path: Path) -> None:
    # two users: alice bursts, bob does not
    findings = _scan_with_correlation(
        [_event(0, 0, "alice"), _event(0, 5, "bob"), _event(0, 10, "alice"), _event(0, 15, "alice")],
        _corr_rule(300),
        tmp_path,
    )
    corr = [f for f in findings if f.kind == "correlation"]
    assert len(corr) == 1
    assert corr[0].fields == {"user": "alice"}

    # a burst that stays above the threshold is reported once, not per event
    findings = _scan_with_correlation(
        [_event(0, 0), _event(0, 1), _event(0, 2), _event(0, 3), _event(0, 4)], _corr_rule(300), tmp_path
    )
    assert len([f for f in findings if f.kind == "correlation"]) == 1

    # after the burst subsides, a later burst is reported again
    findings = _scan_with_correlation(
        [
            _event(0, 0), _event(0, 1), _event(0, 2),
            _event(3, 0), _event(3, 1), _event(3, 2),
        ],
        _corr_rule(60),
        tmp_path,
    )
    corr = [f for f in findings if f.kind == "correlation"]
    assert len(corr) == 2, corr


def test_value_count_correlation(tmp_path: Path) -> None:
    from src.scanner import Event, load_correlation_rules, load_rules, scan
    import json as _json

    base = textwrap.dedent(
        r"""
        title: Denied call
        id: 11111111-2222-3333-4444-555555555555
        kind: base
        description: test
        tags: []
        source: test
        level: informational
        detection:
          selections:
            - name: selection
              alternatives:
                - - field: errorCode
                    modifier: exact
                    values: ["AccessDenied"]
          condition: selection
        """
    )
    corr = textwrap.dedent(
        """
        title: Sweep
        id: bbbbbbbb-cccc-dddd-eeee-ffffffffffff
        kind: correlation
        description: test
        tags: []
        source: test
        correlation:
          type: value_count
          rules: [11111111-2222-3333-4444-555555555555]
          group_by: [user]
          timespan_seconds: 600
          condition:
            gte: 3
            field: eventName
        level: high
        """
    )
    rules_dir = tmp_path / "vc"
    write_rule(rules_dir, "base.rule.yml", base)
    write_rule(rules_dir, "corr.rule.yml", corr)
    events = []
    # 3 distinct APIs from alice inside the window, plus one repeated API
    for number, name in enumerate(["A", "A", "B", "C"], 1):
        events.append(
            Event(
                {
                    "time": f"2026-12-16T01:00:0{number}Z",
                    "logsource": {"product": "aws"},
                    "errorCode": "AccessDenied",
                    "eventName": name,
                    "user": "alice",
                },
                number,
            )
        )
    findings = scan(events, load_rules(rules_dir), correlation_rules=load_correlation_rules(rules_dir))
    vc = [f for f in findings if f.kind == "correlation"]
    assert len(vc) == 1, vc
    assert vc[0].window["distinct"] == 3 and vc[0].window["count"] == 3


def test_scanner_on_cloud_example() -> None:
    from src.scanner import load_correlation_rules, load_rules, read_log, scan

    rules_dir = REPO_ROOT / "rules"
    events = list(read_log(REPO_ROOT / "examples" / "cloud-events.jsonl", "jsonl"))
    findings = scan(
        events,
        load_rules(rules_dir),
        correlation_rules=load_correlation_rules(rules_dir),
    )
    corr = {f.title: f for f in findings if f.kind == "correlation"}
    assert set(corr) == {
        "Burst of EC2 DryRun Calls From One Identity",
        "Azure Resource Manager Validate Sweep",
        "AWS Access Denied Sweep Across Many APIs",
    }
    assert corr["Burst of EC2 DryRun Calls From One Identity"].window["count"] == 10
    assert corr["Azure Resource Manager Validate Sweep"].window["count"] == 5
    assert corr["AWS Access Denied Sweep Across Many APIs"].window["distinct"] == 15

    # a clean base scan with --window 30s loses the 40-second DryRun burst
    narrowed = scan(
        events,
        load_rules(rules_dir),
        correlation_rules=load_correlation_rules(rules_dir),
        window=30,
    )
    narrowed_titles = {f.title for f in narrowed if f.kind == "correlation"}
    assert "Burst of EC2 DryRun Calls From One Identity" not in narrowed_titles


def test_html_report() -> None:
    from src.report import ReportMeta, render_html, sort_findings
    from src.scanner import Finding

    finding = Finding(
        rule_id="r-1",
        title="Example <script>alert(1)</script> & rule",
        level="high",
        tags=["attack.t1059"],
        description="A <b>description</b>.",
        source="test-source",
        line_no=7,
        fields={"cs-uri-stem": "/.env", "cs-user-agent": 'ua "quoted"'},
        kind="base",
    )
    low = Finding(
        rule_id="r-2",
        title="Low priority",
        level="low",
        tags=[],
        description="",
        source="",
        line_no=1,
        fields={},
    )
    ordered = sort_findings([low, finding])
    assert [f.rule_id for f in ordered] == ["r-1", "r-2"], "highest severity first"

    document = render_html(
        [finding, low],
        ReportMeta(log_path="examples/x.log", log_format="nginx", events_scanned=3, window="10m"),
    )
    assert document.startswith("<!DOCTYPE html>")
    assert "<title>agent-hunt report</title>" in document
    assert "3 events scanned" in document
    assert "2 finding(s)" in document
    assert "window override: 10m" in document
    # Escaping: raw tags must not survive; the escaped text must be present.
    assert "<script>alert(1)</script>" not in document
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "&lt;b&gt;description&lt;/b&gt;" in document
    assert 'ua &quot;quoted&quot;' in document
    # Self-contained: no external resources, no scripts.
    lowered = document.lower()
    assert "<script" not in lowered
    assert "http://" not in lowered and "https://" not in lowered
    assert "<link" not in lowered and "@import" not in lowered
    assert "src=" not in lowered
    assert "attack.t1059" in document

    empty = render_html([], ReportMeta(events_scanned=0))
    assert "No findings." in empty


def test_scanner_html_flag(tmp_path: Path) -> None:
    import contextlib
    import io

    from src.scanner import main

    out = tmp_path / "report.html"
    with contextlib.redirect_stdout(io.StringIO()):
        code = main(
            [
                "--log",
                str(REPO_ROOT / "examples" / "nginx-attack.log"),
                "--format",
                "nginx",
                "--rules",
                str(REPO_ROOT / "rules"),
                "--html",
                str(out),
            ]
        )
    assert code == 0
    assert out.is_file()
    text = out.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in text
    assert "Attack Agent Write Test on a Container Registry" in text
    # --window is reflected in the report metadata
    out2 = tmp_path / "report2.html"
    with contextlib.redirect_stdout(io.StringIO()):
        main(
            [
                "--log",
                str(REPO_ROOT / "examples" / "nginx-attack.log"),
                "--format",
                "nginx",
                "--rules",
                str(REPO_ROOT / "rules"),
                "--window",
                "30s",
                "--html",
                str(out2),
            ]
        )
    assert "window override: 30s" in out2.read_text(encoding="utf-8")


def test_strict_conversion_fails_on_bad_rule(tmp_path: Path) -> None:
    """The CI step turns any conversion failure into a non-zero exit."""
    from src.convert import main as convert_main

    upstream = tmp_path / "upstream"
    out = tmp_path / "out"
    report = tmp_path / "report.json"
    # A rule the converter cannot faithfully express (unknown top-level key).
    write_rule(upstream, "bad.yml", BASE_RULE + "\nnonsense_key: 1\n")

    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()):
        strict_code = convert_main(["--upstream", str(upstream), "--out", str(out), "--report", str(report), "--strict"])
        lenient_code = convert_main(["--upstream", str(upstream), "--out", str(out)])
    assert strict_code == 1, "strict mode must exit non-zero when a rule fails"
    assert lenient_code == 0, "without --strict a bad rule is reported, not fatal"
    assert '"failed": 1' in report.read_text(encoding="utf-8")


def main() -> int:
    # Sandboxed machines can block the OS temp directory; keep fixtures inside
    # the repository so the suite never depends on TMP being writable.
    tmp_path = REPO_ROOT / "_test_tmp"
    if tmp_path.exists():
        shutil.rmtree(tmp_path, ignore_errors=True)
    tmp_path.mkdir(parents=True, exist_ok=True)
    try:
        check("split_field_key", test_split_field_key)
        check("parse_timespan", test_parse_timespan)
        check("base rule is lossless", lambda: test_base_rule_is_lossless(tmp_path))
        check("correlation rule is preserved", lambda: test_correlation_rule_is_preserved(tmp_path))
        check("unknown key is reported", lambda: test_unknown_top_level_key_is_reported(tmp_path))
        check("every upstream rule converts", test_every_upstream_rule_converts)
        check("converted output well formed", test_converted_output_is_well_formed)
        check("condition evaluator", test_condition_evaluator)
        check("scanner on sample logs", test_scanner_on_sample_logs)
        check("parse window", test_parse_window)
        check("timestamps", test_timestamps)
        check("correlation condition", test_correlation_condition)
        check("sliding window correlation", lambda: test_sliding_window_correlation(tmp_path))
        check("correlation grouping and rounds", lambda: test_correlation_groups_and_rounds(tmp_path))
        check("value_count correlation", lambda: test_value_count_correlation(tmp_path))
        check("scanner on cloud example", test_scanner_on_cloud_example)
        check("html report", test_html_report)
        check("scanner --html flag", lambda: test_scanner_html_flag(tmp_path))
        check("strict conversion fails on bad rule", lambda: test_strict_conversion_fails_on_bad_rule(tmp_path))
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)

    if FAILURES:
        print(f"\n{len(FAILURES)} check(s) failed")
        return 1
    print("\nall checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
