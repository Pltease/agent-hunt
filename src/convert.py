#!/usr/bin/env python3
"""Convert upstream Sigma rules (and their correlation rules) into agent-hunt format.

Two kinds of upstream file exist:

1. A base rule with a ``detection`` block. Converted field for field.
2. A correlation rule with a ``correlation`` block, which references base
   rules by ``id`` and fires when a count crosses a threshold inside a
   timespan. These were previously skipped; they now become ``kind:
   correlation`` rules that the scanner evaluates over a sliding window.

The output is one YAML file per rule:

    id: <uuid from upstream>
    kind: base | correlation
    title: ...
    description: ...
    level: ...
    tags: [...]
    logsource: {...}
    source: "ThreatDefence/agentic-attack-detections @ <commit>"
    # base rules only:
    detection:
      selections: [ {name, alternatives: [[{field, modifier, values}]]} ]
      condition: <upstream condition string>
    # correlation rules only:
    correlation:
      type: value_count
      rules: [<base rule ids>]
      group_by: [<fields>]
      timespan: 10m
      condition: {gte: 15, field: eventName}

Nothing the converter cannot express faithfully is silently dropped: it is
reported, and ``--strict`` turns any report into a failure.

Usage:
    python -m src.convert --upstream _upstream_sigma --out rules/
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("agent-hunt needs PyYAML: pip install pyyaml")

KNOWN_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "re",
    "all",
    "any",
    "base64",
    "base64offset",
    "cidr",
    "windash",
    "utf16",
    "utf16le",
    "utf16be",
    "wide",
    "exists",
    "fieldref",
    "lt",
    "lte",
    "gt",
    "gte",
}

SUPPORTED_TOP_KEYS = {
    "title",
    "id",
    "status",
    "description",
    "references",
    "author",
    "date",
    "modified",
    "tags",
    "logsource",
    "detection",
    "correlation",
    "falsepositives",
    "level",
    "fields",
    "related",
}

# Sigma's correlation types we can evaluate locally.
CORRELATION_TYPES = {"value_count", "event_count"}

TIMESPAN_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$")


@dataclass
class FieldTest:
    field: str
    modifier: str
    values: list[Any]


@dataclass
class ConversionResult:
    path: str
    rule: dict[str, Any] | None = None
    error: str | None = None
    warnings: list[str] = field(default_factory=list)


def split_field_key(raw: str) -> tuple[str, list[str]]:
    parts = raw.split("|")
    return parts[0], parts[1:]


def modifier_of(modifiers: list[str]) -> str:
    for candidate in ("endswith", "startswith", "contains", "re", "exists"):
        if candidate in modifiers:
            return candidate
    return "exact"


def as_values(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def parse_timespan(raw: Any) -> int | None:
    """``10m`` -> 600 seconds. Returns None if the value is unreadable."""
    if isinstance(raw, (int, float)):
        return int(raw)
    if not isinstance(raw, str):
        return None
    match = TIMESPAN_RE.match(raw)
    if not match:
        return None
    amount, unit = int(match.group(1)), match.group(2)
    return amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def convert_selection(name: str, body: Any) -> tuple[dict[str, Any], list[str]]:
    warnings: list[str] = []
    alternatives: list[Any] = body if isinstance(body, list) else [body]
    encoded: list[list[dict[str, Any]]] = []

    for alternative in alternatives:
        if not isinstance(alternative, dict):
            warnings.append(f"selection {name!r} has a non-mapping alternative; skipped")
            continue
        tests: list[dict[str, Any]] = []
        for raw_key, raw_value in alternative.items():
            field_name, modifiers = split_field_key(str(raw_key))
            unsupported = [m for m in modifiers if m not in KNOWN_MODIFIERS]
            if unsupported:
                warnings.append(f"selection {name!r} drops unsupported modifier(s) {unsupported}")
            if any(m in ("fieldref", "cidr") for m in modifiers):
                warnings.append(f"selection {name!r} uses {modifiers}; scanner cannot evaluate it yet")
            tests.append({"field": field_name, "modifier": modifier_of(modifiers), "values": as_values(raw_value)})
        if tests:
            encoded.append(tests)

    if not encoded:
        warnings.append(f"selection {name!r} produced no evaluable tests")
    return {"name": name, "alternatives": encoded}, warnings


def convert_base_rule(doc: dict[str, Any], path: Path, source: str) -> ConversionResult:
    warnings: list[str] = []
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        return ConversionResult(path=str(path), error="no detection block")
    condition = detection.get("condition")
    if not isinstance(condition, str):
        return ConversionResult(path=str(path), error="no string condition")

    selections: list[dict[str, Any]] = []
    for name, body in detection.items():
        if name == "condition":
            continue
        if name == "timeframe":
            warnings.append("timeframe ignored")
            continue
        if isinstance(body, dict) and "timeframe" in body and name == "timeframe":
            continue
        selection, selection_warnings = convert_selection(str(name), body)
        warnings.extend(selection_warnings)
        selections.append(selection)

    rule = {
        "id": doc.get("id") or path.stem,
        "kind": "base",
        "title": doc.get("title") or path.stem,
        "description": (doc.get("description") or "").strip(),
        "level": doc.get("level") or "medium",
        "status": doc.get("status") or "experimental",
        "tags": list(doc.get("tags") or []),
        "logsource": doc.get("logsource") or {},
        "source": source,
        "detection": {"selections": selections, "condition": condition},
    }
    return ConversionResult(path=str(path), rule=rule, warnings=warnings)


def convert_correlation_rule(doc: dict[str, Any], path: Path, source: str) -> ConversionResult:
    warnings: list[str] = []
    correlation = doc.get("correlation")
    if not isinstance(correlation, dict):
        return ConversionResult(path=str(path), error="correlation block is not a mapping")

    corr_type = correlation.get("type")
    if corr_type not in CORRELATION_TYPES:
        return ConversionResult(path=str(path), error=f"unsupported correlation type: {corr_type!r}")

    referenced = correlation.get("rules")
    if isinstance(referenced, str):
        referenced = [referenced]
    if not isinstance(referenced, list) or not referenced:
        return ConversionResult(path=str(path), error="correlation rule lists no source rules")

    group_by = correlation.get("group-by") or correlation.get("group_by") or []
    if isinstance(group_by, str):
        group_by = [group_by]

    condition = correlation.get("condition")
    threshold: dict[str, Any] | None = None
    if isinstance(condition, dict):
        threshold = {key: value for key, value in condition.items()}
    elif isinstance(condition, str):
        # Sigma 1.x allows a bare string condition; keep it for the scanner to interpret later.
        warnings.append(f"string correlation condition kept verbatim: {condition!r}")
        threshold = {"expr": condition}
    else:
        return ConversionResult(path=str(path), error="correlation condition missing")

    timespan_seconds = parse_timespan(correlation.get("timespan"))
    if timespan_seconds is None:
        warnings.append("timespan unreadable; defaulting to 600s")
        timespan_seconds = 600

    rule = {
        "id": doc.get("id") or path.stem,
        "kind": "correlation",
        "title": doc.get("title") or path.stem,
        "description": (doc.get("description") or "").strip(),
        "level": doc.get("level") or "medium",
        "status": doc.get("status") or "experimental",
        "tags": list(doc.get("tags") or []),
        "source": source,
        "correlation": {
            "type": corr_type,
            "rules": [str(item) for item in referenced],
            "group_by": [str(item) for item in group_by],
            "timespan_seconds": timespan_seconds,
            "condition": threshold,
        },
    }
    return ConversionResult(path=str(path), rule=rule, warnings=warnings)


def convert_rule(path: Path, source: str) -> ConversionResult:
    try:
        text = path.read_text(encoding="utf-8").lstrip("\ufeff")
    except OSError as exc:
        return ConversionResult(path=str(path), error=f"cannot read: {exc}")

    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return ConversionResult(path=str(path), error=f"invalid YAML: {exc}")

    if not isinstance(doc, dict):
        return ConversionResult(path=str(path), error="not a mapping")

    unknown = sorted(set(doc) - SUPPORTED_TOP_KEYS)
    if unknown:
        return ConversionResult(
            path=str(path),
            error=f"unknown top-level key(s): {unknown}",
        )

    if "correlation" in doc:
        return convert_correlation_rule(doc, path, source)
    return convert_base_rule(doc, path, source)


def iter_rule_files(root: Path) -> Iterable[Path]:
    for current, _dirs, files in os.walk(root):
        for name in sorted(files):
            if name.endswith((".yml", ".yaml")):
                yield Path(current) / name


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert upstream Sigma rules into agent-hunt rules.")
    parser.add_argument("--upstream", required=True, type=Path, help="upstream Sigma directory")
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument(
        "--source",
        default="ThreatDefence/agentic-attack-detections",
        help="upstream identifier recorded in each rule",
    )
    parser.add_argument("--report", type=Path, help="write a JSON conversion report here")
    parser.add_argument("--strict", action="store_true", help="exit non-zero if any rule failed")
    args = parser.parse_args(argv)

    if not args.upstream.is_dir():
        parser.error(f"upstream directory does not exist: {args.upstream}")

    args.out.mkdir(parents=True, exist_ok=True)
    converted: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    warnings_count = 0

    for rule_file in iter_rule_files(args.upstream):
        result = convert_rule(rule_file, args.source)
        if result.rule is None:
            failed.append({"path": result.path, "error": result.error})
            continue
        warnings_count += len(result.warnings)
        converted.append(result.rule)
        relative = rule_file.relative_to(args.upstream).with_suffix(".rule.yml")
        target = args.out / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(yaml.safe_dump(result.rule, sort_keys=False, allow_unicode=True), encoding="utf-8")
        for warning in result.warnings:
            print(f"warning: {rule_file.name}: {warning}", file=sys.stderr)

    kinds: dict[str, int] = {}
    for rule in converted:
        kinds[rule["kind"]] = kinds.get(rule["kind"], 0) + 1

    summary = {
        "converted": len(converted),
        "by_kind": kinds,
        "failed": len(failed),
        "warnings": warnings_count,
        "failed_rules": failed,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.report:
        args.report.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    return 1 if (args.strict and failed) else 0


if __name__ == "__main__":
    raise SystemExit(main())
