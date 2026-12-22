#!/usr/bin/env python3
"""Evaluate agent-hunt rules against a log file.

What the scanner does
---------------------
1. Load every ``*.rule.yml`` under ``rules/``.
2. For each log event (one JSON object per line), try each ``kind: base`` rule.
   A rule matches when its Sigma-style ``condition`` expression holds.  The
   expression grammar is the subset Sigma allows and agent-hunt's converter
   emits: selector names, ``and`` / ``or`` / ``not``, ``1 of <prefix>*``,
   ``all of <prefix>*`` and ``all of them`` / ``1 of them``.
3. Emit a finding per (event, rule) with the matched fields as evidence.
4. Run ``kind: correlation`` rules over the base findings: for each rule, the
   base events that matched one of its source rules are grouped by ``group_by``
   and counted inside a sliding ``timespan`` window.  When the count crosses
   the condition threshold a single finding is emitted for that window (and the
   window is not reported again until the burst subsides).  ``--window``
   overrides ``timespan`` for every correlation rule, so an analyst can tune
   it without editing rules.

Sliding window
--------------
Events are ordered by their timestamp field (``time``, ``timestamp``,
``@timestamp``, ``ts``, ``created_at``, ``"EventTime``, ...; a string or epoch
seconds).  Access logs use ``%d/%b/%Y:%H:%M:%S %z``.  Window length is the
elapsed time between the oldest and newest event in the window: an event at
``t`` counts while ``t - oldest <= window``, so 10:00:00 and 10:05:00 are in a
five-minute window together.  Events with equal timestamps are always in the
same window.  Events without a readable timestamp cannot be windowed and are
skipped, with a note on stderr.  Correlation windows need events in time
order; a log whose timestamps move backwards is read but warned about.

Field matching
--------------
A selector is a list of *alternatives*: a list of field tests, all of which
must hold.  An alternative holds when every test matches; a selector holds
when any alternative does.  Tests use Sigma's modifiers: ``exact`` (default),
``contains``, ``startswith``, ``endswith``, ``re``, ``exists``.

Field names
-----------
Rules use Sigma's flat names (``Image``, ``ParentImage``, ``CommandLine``,
``cs-uri-stem``, ...).  Events are flattened: nested objects become dotted
paths and both the full path and the leaf name are indexed.  So a JSON event
``{"process": {"name": "nmap"}}`` is reachable as ``process.name`` and as
``name``.  Access is case-insensitive.

Log formats
-----------
``jsonl``  one JSON object per line; dotted keys and nested objects both work.
``nginx``  combined access log: ``ip - user [time] "METHOD path proto" status size "referer" "ua"``.

Usage
-----
    python -m src.scanner --log examples/nginx.log --format nginx
    python -m src.scanner --log examples/events.jsonl --format jsonl --json findings.json
    python -m src.scanner --log examples/cloud-events.jsonl --format jsonl --window 30s
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("agent-hunt needs PyYAML: pip install pyyaml")

# ---------------------------------------------------------------------------
# Rule model
# ---------------------------------------------------------------------------


@dataclass
class FieldTest:
    field: str
    modifier: str
    values: list[Any]

    def matches(self, event: "Event") -> bool:
        actual = event.get(self.field)
        if self.modifier == "exists":
            want = self.values[0] if self.values else True
            return (actual is not None) == bool(want)
        if actual is None:
            return False
        actual_text = str(actual)
        lowered = actual_text.lower()
        for value in self.values:
            if self.modifier == "exact":
                if lowered == str(value).lower():
                    return True
            elif self.modifier == "contains":
                if str(value).lower() in lowered:
                    return True
            elif self.modifier == "startswith":
                if lowered.startswith(str(value).lower()):
                    return True
            elif self.modifier == "endswith":
                if lowered.endswith(str(value).lower()):
                    return True
            elif self.modifier == "re":
                try:
                    if re.search(str(value), actual_text, re.IGNORECASE):
                        return True
                except re.error:
                    return False
        return False


@dataclass
class Selection:
    name: str
    alternatives: list[list[FieldTest]]

    def matches(self, event: "Event") -> bool:
        for alternative in self.alternatives:
            if all(test.matches(event) for test in alternative):
                return True
        return False


@dataclass
class Rule:
    id: str
    title: str
    description: str
    level: str
    tags: list[str]
    source: str
    logsource: dict[str, Any]
    selections: list[Selection]
    condition: str
    kind: str = "base"

    def matches(self, event: "Event") -> bool:
        if not self.logsource_matches(event):
            return False
        by_name = {sel.name: sel.matches(event) for sel in self.selections}
        return eval_condition(self.condition, by_name, [sel.name for sel in self.selections])

    def logsource_matches(self, event: "Event") -> bool:
        """A logsource constrains the event's product/category when the event says."""
        for key in ("product", "category", "service"):
            want = self.logsource.get(key)
            if not want:
                continue
            actual = event.get(f"logsource.{key}") or event.get(key)
            if actual is not None and str(actual).lower() != str(want).lower():
                return False
        return True


# ---------------------------------------------------------------------------
# Event model
# ---------------------------------------------------------------------------


class Event:
    """A flattened log record with case-insensitive field access."""

    def __init__(self, raw: dict[str, Any], line_no: int = 0) -> None:
        self.raw = raw
        self.line_no = line_no
        self._fields: dict[str, str] = {}
        self._flatten("", raw)

    def _flatten(self, prefix: str, value: Any) -> None:
        if isinstance(value, dict):
            for key, inner in value.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                self._flatten(path, inner)
                # Leaf name is also addressable when unambiguous (first wins).
                leaf = str(key).lower()
                if leaf not in self._fields:
                    self._fields[leaf] = _stringify(inner)
        else:
            if prefix:
                self._fields[prefix.lower()] = _stringify(value)

    def get(self, name: str) -> str | None:
        return self._fields.get(name.lower())

    def timestamp(self) -> float | None:
        """Epoch seconds from the event's first recognised timestamp field."""
        for name in TIMESTAMP_FIELDS:
            raw = self.get(name)
            if raw is not None:
                parsed = parse_timestamp(raw)
                if parsed is not None:
                    return parsed
        return None


def _stringify(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

TIMESTAMP_FIELDS = (
    "time",
    "timestamp",
    "@timestamp",
    "ts",
    "eventtime",
    "created_at",
    "createdat",
    "datetime",
    "date",
)

_NGINX_TIME_RE = re.compile(
    r"^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{1,2}):(\d{2}):(\d{2})(?:\s*([+-])(\d{2}):?(\d{2}))?$"
)
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


def parse_timestamp(raw: Any) -> float | None:
    """Parse a common log timestamp into epoch seconds, or None."""
    if isinstance(raw, datetime):
        return raw.timestamp()
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None

    match = _NGINX_TIME_RE.match(text)
    if match:
        day, month_name, year, hour, minute, second, sign, off_h, off_m = match.groups()
        month = _MONTHS.get(month_name.lower())
        if month is None:
            return None
        offset = timedelta(0)
        if sign:
            offset = timedelta(hours=int(off_h), minutes=int(off_m))
            if sign == "-":
                offset = -offset
        try:
            value = datetime(int(year), month, int(day), int(hour), int(minute), int(second), tzinfo=timezone(offset))
        except ValueError:
            return None
        return value.timestamp()

    try:
        numeric = float(text)
    except ValueError:
        numeric = None
    if numeric is not None and re.fullmatch(r"\d+(?:\.\d+)?", text):
        # Epoch seconds, or epoch milliseconds for 13-digit values.
        if "." not in text and len(text) >= 13:
            return numeric / 1000.0
        return numeric

    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        value = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


# ---------------------------------------------------------------------------
# Condition expression evaluator
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(r"\s*(\(|\)|and\b|or\b|not\b|[A-Za-z_][A-Za-z0-9_*-]*|\d+)")


class ConditionError(ValueError):
    pass


def tokenize(expression: str) -> list[str]:
    tokens: list[str] = []
    position = 0
    while position < len(expression):
        match = TOKEN_RE.match(expression, position)
        if not match:
            raise ConditionError(f"cannot tokenize at {expression[position:position + 20]!r}")
        position = match.end()
        token = match.group(1)
        if token not in ("(", ")"):
            lowered = token.lower()
            if lowered in ("and", "or", "not"):
                token = lowered
        tokens.append(token)
    return tokens


def resolve_selector_names(tokens: list[str], available: list[str]) -> list[str]:
    """Expand ``1 of selection_*`` style wildcards when they appear in the expression."""
    expanded: list[str] = []
    index = 0
    names = set(available)
    while index < len(tokens):
        token = tokens[index]
        if (
            token.isdigit()
            and index + 2 < len(tokens)
            and tokens[index + 1] == "of"
            and (tokens[index + 2].endswith("*") or tokens[index + 2].lower() == "them")
        ):
            pattern = tokens[index + 2]
            expanded.extend([token, "of", pattern])
            index += 3
            continue
        expanded.append(token)
        index += 1
    return [name for name in expanded if name not in names and name != ""]


class Parser:
    """Recursive-descent parser over the selector-name level of a condition."""

    def __init__(self, tokens: list[str], values: dict[str, bool]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.values = values

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def eat(self, expected: str | None = None) -> str:
        token = self.peek()
        if token is None:
            raise ConditionError("unexpected end of condition")
        if expected is not None and token != expected:
            raise ConditionError(f"expected {expected!r} at token {self.pos}, got {token!r}")
        self.pos += 1
        return token

    def parse(self) -> bool:
        if not self.tokens:
            raise ConditionError("empty condition")
        value = self.parse_or()
        if self.pos != len(self.tokens):
            raise ConditionError(f"trailing tokens: {self.tokens[self.pos:]!r}")
        return value

    def parse_or(self) -> bool:
        value = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.eat()
            value = self.parse_and() or value
        return value

    def parse_and(self) -> bool:
        value = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.eat()
            value = self.parse_not() and value
        return value

    def parse_not(self) -> bool:
        if self.peek() is not None and self.peek().lower() == "not":
            self.eat()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self) -> bool:
        token = self.peek()
        if token is None:
            raise ConditionError("unexpected end of condition")
        if token == "(":
            self.eat("(")
            value = self.parse_or()
            self.eat(")")
            return value
        if token.lower() == "all":
            self.eat()
            if self.peek() is None or self.peek().lower() != "of":
                raise ConditionError("'all' must be followed by 'of'")
            self.eat()
            pattern = self.eat()
            return self.match_pattern(pattern, require_all=True)
        if token.isdigit():
            count = int(self.eat())
            if self.peek() is None or self.peek().lower() != "of":
                raise ConditionError("counted match must be followed by 'of'")
            self.eat()
            pattern = self.eat()
            return self.match_pattern(pattern, require_all=False, at_least=count)
        self.eat()
        return self.values.get(token, False)

    def match_pattern(self, pattern: str, require_all: bool, at_least: int = 1) -> bool:
        if pattern.lower() == "them":
            names = list(self.values)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            names = [name for name in self.values if name.startswith(prefix)]
        else:
            names = [pattern] if pattern in self.values else []
        hits = sum(1 for name in names if self.values.get(name, False))
        if require_all:
            return len(names) > 0 and hits == len(names)
        return hits >= at_least


def eval_condition(expression: str, values: dict[str, bool], available: list[str] | None = None) -> bool:
    parser = Parser(tokenize(expression), values)
    return parser.parse()


# ---------------------------------------------------------------------------
# Correlation conditions
# ---------------------------------------------------------------------------

COMPARATORS = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "==", "==": "=="}

_CORR_TOKEN_RE = re.compile(
    r"\s*(>=|<=|==|!=|>|<|\(|\)|\d+(?:\.\d+)?\b|[A-Za-z_][A-Za-z0-9_.-]*)"
)

TIMESPAN_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$")


class ConditionNode:
    """Base class for a correlation condition expression."""

    def threshold(self) -> float:
        raise ConditionError("correlation condition has no numeric threshold")

    def evaluate(self, count: int, counts_by_field: dict[str, int]) -> bool:  # pragma: no cover
        raise NotImplementedError


@dataclass
class CompareNode(ConditionNode):
    op: str
    value: float

    def threshold(self) -> float:
        return self.value

    def evaluate(self, count: int, counts_by_field: dict[str, int]) -> bool:
        if self.op == ">":
            return count > self.value
        if self.op == ">=":
            return count >= self.value
        if self.op == "<":
            return count < self.value
        if self.op == "<=":
            return count <= self.value
        if self.op == "==":
            return count == self.value
        return count != self.value


@dataclass
class BoolNode(ConditionNode):
    op: str
    left: ConditionNode
    right: ConditionNode

    def threshold(self) -> float:
        # A usable pre-filter: the smallest count at which the expression can hold.
        left, right = self.left.threshold(), self.right.threshold()
        if self.op == "or":
            return min(left, right)
        if self.op == "and":
            return max(left, right)
        return left

    def evaluate(self, count: int, counts_by_field: dict[str, int]) -> bool:
        if self.op == "or":
            return self.left.evaluate(count, counts_by_field) or self.right.evaluate(count, counts_by_field)
        if self.op == "and":
            return self.left.evaluate(count, counts_by_field) and self.right.evaluate(count, counts_by_field)
        return not self.left.evaluate(count, counts_by_field)


def parse_correlation_condition(condition: Any) -> ConditionNode:
    """Turn a converted correlation condition into a node.

    Accepts ``{gte: 15, field: eventName}`` and the Sigma 1.x string form
    ``count() > 10`` / ``count() >= 10 and count() < 100``.
    """
    if isinstance(condition, dict):
        unknown = [key for key in condition if key not in COMPARATORS and key not in ("field", "alias")]
        if unknown:
            raise ConditionError(f"unsupported correlation condition key(s): {unknown}")
        comparators = [key for key in condition if key in COMPARATORS]
        if not comparators:
            raise ConditionError(f"correlation condition has no comparator: {sorted(condition)}")
        if len(comparators) > 1:
            raise ConditionError(
                f"correlation condition has more than one comparator: {comparators} "
                "(use a string condition such as 'count() >= 2 and count() < 5')"
            )
        comparator = comparators[0]
        value = condition[comparator]
        try:
            return CompareNode(COMPARATORS[comparator], float(value))
        except (TypeError, ValueError):
            raise ConditionError(f"correlation threshold is not numeric: {value!r}") from None
    if isinstance(condition, str):
        return _parse_corr_expr(condition)
    raise ConditionError("correlation condition missing")


def _parse_corr_expr(text: str) -> ConditionNode:
    tokens: list[str] = []
    position = 0
    while position < len(text):
        match = _CORR_TOKEN_RE.match(text, position)
        if not match:
            raise ConditionError(f"cannot tokenize correlation condition at {text[position:position + 20]!r}")
        position = match.end()
        token = match.group(1)
        lowered = token.lower()
        tokens.append(lowered if lowered in ("and", "or", "not") else token)
    index = 0

    def peek() -> str | None:
        return tokens[index] if index < len(tokens) else None

    def eat(expected: str | None = None) -> str:
        nonlocal index
        token = peek()
        if token is None:
            raise ConditionError("unexpected end of correlation condition")
        if expected is not None and token != expected:
            raise ConditionError(f"expected {expected!r}, got {token!r}")
        index += 1
        return token

    def parse_or() -> ConditionNode:
        value = parse_and()
        while peek() == "or":
            eat()
            value = BoolNode("or", value, parse_and())
        return value

    def parse_and() -> ConditionNode:
        value = parse_not()
        while peek() == "and":
            eat()
            value = BoolNode("and", value, parse_not())
        return value

    def parse_not() -> ConditionNode:
        if peek() == "not":
            eat()
            return BoolNode("not", parse_not(), CompareNode("==", 0))
        return parse_atom()

    def parse_atom() -> ConditionNode:
        token = peek()
        if token is None:
            raise ConditionError("unexpected end of correlation condition")
        if token == "(":
            eat()
            value = parse_or()
            eat(")")
            return value
        if token == "count" and index + 1 < len(tokens) and tokens[index + 1] == "(":
            eat()
            eat()
            eat(")")
        elif token != "count":
            raise ConditionError(f"unsupported correlation term {token!r}")
        op = eat()
        if op not in (">", ">=", "<", "<=", "==", "!="):
            raise ConditionError(f"expected comparator, got {op!r}")
        try:
            value = float(eat())
        except ValueError:
            raise ConditionError("correlation threshold is not numeric") from None
        return CompareNode(op, value)

    node = parse_or()
    if index != len(tokens):
        raise ConditionError(f"trailing tokens: {tokens[index:]!r}")
    return node


# ---------------------------------------------------------------------------
# Log readers
# ---------------------------------------------------------------------------

NGINX_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) (?P<size>\S+) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)


def read_nginx(path: Path) -> Iterable[Event]:
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line_no, line in enumerate(handle, 1):
            match = NGINX_PATTERN.search(line)
            if not match:
                continue
            groups = match.groupdict()
            yield Event(
                {
                    "logsource": {"category": "webserver"},
                    "c-ip": groups["ip"],
                    "cs-method": groups["method"],
                    "cs-uri-stem": groups["path"],
                    "cs-user-agent": groups["ua"],
                    "sc-status": groups["status"],
                    "cs-referer": groups["referer"],
                    "time": groups["time"],
                },
                line_no,
            )


def read_jsonl(path: Path) -> Iterable[Event]:
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(raw, dict):
                yield Event(raw, line_no)


def read_log(path: Path, fmt: str) -> Iterable[Event]:
    if fmt == "nginx":
        return read_nginx(path)
    if fmt == "jsonl":
        return read_jsonl(path)
    raise SystemExit(f"unknown format: {fmt!r} (use nginx or jsonl)")


# ---------------------------------------------------------------------------
# Rule loading
# ---------------------------------------------------------------------------


def load_rule(path: Path) -> Rule:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    selections = [
        Selection(
            name=sel["name"],
            alternatives=[
                [
                    FieldTest(field=test["field"], modifier=test["modifier"], values=list(test["values"]))
                    for test in alternative
                ]
                for alternative in sel["alternatives"]
            ],
        )
        for sel in doc["detection"]["selections"]
    ]
    return Rule(
        id=doc.get("id") or path.stem,
        title=doc.get("title") or path.stem,
        description=(doc.get("description") or "").strip(),
        level=doc.get("level") or "medium",
        tags=list(doc.get("tags") or []),
        source=doc.get("source") or "",
        logsource=doc.get("logsource") or {},
        selections=selections,
        condition=doc["detection"]["condition"],
    )


def load_rules(root: Path) -> list[Rule]:
    """Load every ``kind: base`` rule under ``root``."""
    rules: list[Rule] = []
    for path in sorted(root.rglob("*.rule.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if doc.get("kind") != "base":
            continue
        rules.append(load_rule(path))
    return rules


@dataclass
class CorrelationRule:
    id: str
    title: str
    description: str
    level: str
    tags: list[str]
    source: str
    type: str
    source_rules: list[str]
    group_by: list[str]
    timespan_seconds: float
    condition: ConditionNode
    value_field: str | None = None

    @property
    def threshold(self) -> float:
        return self.condition.threshold()


def load_correlation_rules(root: Path) -> list[CorrelationRule]:
    """Load every ``kind: correlation`` rule under ``root``.

    Cross-reference problems (an unknown source rule id, an unreadable
    condition, a timespan the converter could not parse) are reported on
    stderr and the rule is skipped rather than guessed at.
    """
    rules: list[CorrelationRule] = []
    base_ids = {rule.id for rule in load_rules(root)}
    for path in sorted(root.rglob("*.rule.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if doc.get("kind") != "correlation":
            continue
        title = doc.get("title") or path.stem
        block = doc.get("correlation") or {}
        corr_type = block.get("type")
        if corr_type not in ("event_count", "value_count"):
            print(f"warning: correlation rule {title!r}: unsupported type {corr_type!r}; skipped", file=sys.stderr)
            continue
        source_rules = block.get("rules") or []
        if isinstance(source_rules, str):
            source_rules = [source_rules]
        missing = [rule_id for rule_id in source_rules if rule_id not in base_ids]
        if missing:
            print(f"warning: correlation rule {title!r}: references unknown base rule(s) {missing}; skipped", file=sys.stderr)
            continue
        try:
            condition = parse_correlation_condition(block.get("condition"))
        except ConditionError as exc:
            print(f"warning: correlation rule {title!r}: {exc}; skipped", file=sys.stderr)
            continue
        timespan = block.get("timespan_seconds")
        try:
            timespan_seconds = float(timespan)
        except (TypeError, ValueError):
            print(f"warning: correlation rule {title!r}: timespan_seconds missing; skipped", file=sys.stderr)
            continue
        if timespan_seconds <= 0:
            print(f"warning: correlation rule {title!r}: timespan_seconds must be positive; skipped", file=sys.stderr)
            continue
        group_by = block.get("group_by") or []
        if isinstance(group_by, str):
            group_by = [group_by]
        condition_block = block.get("condition")
        value_field = None
        if isinstance(condition_block, dict):
            value_field = condition_block.get("field") or condition_block.get("alias")
        if corr_type == "value_count" and not value_field:
            print(
                f"warning: correlation rule {title!r}: value_count rule has no 'field' in its condition; skipped",
                file=sys.stderr,
            )
            continue
        rules.append(
            CorrelationRule(
                id=doc.get("id") or path.stem,
                title=title,
                description=(doc.get("description") or "").strip(),
                level=doc.get("level") or "medium",
                tags=list(doc.get("tags") or []),
                source=doc.get("source") or "",
                type=corr_type,
                source_rules=list(source_rules),
                group_by=list(group_by),
                timespan_seconds=timespan_seconds,
                condition=condition,
                value_field=str(value_field) if value_field else None,
            )
        )
    return rules


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------


def parse_window(value: Any) -> float:
    """``'10m'`` / ``'30s'`` / ``'1h'`` / ``600`` -> seconds."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
    else:
        text = str(value).strip()
        try:
            seconds = float(text)
        except ValueError:
            match = TIMESPAN_RE.match(text)
            if not match:
                raise ValueError(f"cannot parse window {value!r} (use e.g. 30s, 10m, 1h)") from None
            amount, unit = int(match.group(1)), match.group(2)
            seconds = amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    if seconds <= 0:
        raise ValueError(f"window must be positive, got {value!r}")
    return seconds


@dataclass
class Finding:
    rule_id: str
    title: str
    level: str
    tags: list[str]
    description: str
    source: str
    line_no: int
    fields: dict[str, Any] = field(default_factory=dict)
    kind: str = "base"
    # Correlation findings only: the events that made up the window.
    event_lines: list[int] = field(default_factory=list)
    window: dict[str, Any] | None = None


def _group_key(corr: CorrelationRule, event: Event) -> tuple[Any, ...] | None:
    """The ``group_by`` tuple for an event, or None when a field is missing."""
    parts: list[Any] = []
    for name in corr.group_by:
        value = event.get(name)
        if value is None:
            return None
        parts.append(value.lower())
    return tuple(parts)


def _display_value(name: str, event: Event) -> str | None:
    """The event's value for a rule field, preserving its original case."""
    value = event.get(name)
    if value is None:
        return None
    lowered = value.lower()
    for candidate in event._fields.values():
        if candidate.lower() == lowered and candidate != lowered:
            return candidate
    return value


def evaluate_correlations(
    correlation_rules: list[CorrelationRule],
    base_findings: list[Finding],
    events_by_line: dict[int, Event],
    events_in: list[Event],
    window_override: float | None = None,
) -> list[Finding]:
    """Group base findings by ``group_by`` and count them in a sliding window.

    One finding is emitted when the condition first holds for a group; further
    events extend the window while it still holds, and the group is not
    reported again until the condition is false for its latest window.
    """
    corr_findings: list[Finding] = []
    if not correlation_rules or not base_findings:
        return corr_findings

    # Events without usable timestamps cannot be placed in a window.
    untimed = sum(1 for event in events_in if event.timestamp() is None)
    if untimed:
        print(
            f"warning: {untimed} event(s) have no recognizable timestamp and cannot be used in correlation windows",
            file=sys.stderr,
        )

    for corr in correlation_rules:
        window = window_override if window_override is not None else corr.timespan_seconds
        relevant = [finding for finding in base_findings if finding.rule_id in corr.source_rules]
        groups_events: dict[tuple[Any, ...], list[tuple[float, int, Event]]] = {}
        for finding in relevant:
            event = events_by_line.get(finding.line_no)
            if event is None or event.timestamp() is None:
                continue
            key = _group_key(corr, event)
            if key is None:
                continue
            groups_events.setdefault(key, []).append((event.timestamp(), finding.line_no, event))

        for key, items in groups_events.items():
            ordered = sorted(items, key=lambda item: (item[0], item[1]))
            queue: deque[tuple[float, int, Event]] = deque()
            emitting = False
            for stamp, line_no, event in ordered:
                queue.append((stamp, line_no, event))
                while queue and stamp - queue[0][0] > window:
                    queue.popleft()

                counts_by_field: Counter[str] = Counter()
                if corr.type == "value_count":
                    for _, _, item_event in queue:
                        value = item_event.get(corr.value_field or "")
                        if value is not None:
                            counts_by_field[value.lower()] += 1
                    count = len(counts_by_field)
                else:
                    count = len(queue)

                holds = corr.condition.evaluate(count, dict(counts_by_field))
                if holds and not emitting:
                    emitting = True
                    details: dict[str, Any] = {
                        "count": count,
                        "window_seconds": window,
                        "start": _iso(queue[0][0]),
                        "end": _iso(stamp),
                    }
                    for name in corr.group_by:
                        details.setdefault(name, _display_value(name, event) or "")
                    if corr.type == "value_count":
                        details["field"] = corr.value_field or ""
                        details["distinct"] = count
                    corr_findings.append(
                        Finding(
                            rule_id=corr.id,
                            title=corr.title,
                            level=corr.level,
                            tags=corr.tags,
                            description=corr.description,
                            source=corr.source,
                            line_no=event.line_no,
                            fields={name: (details.get(name) or "") for name in corr.group_by},
                            kind="correlation",
                            event_lines=[item[1] for item in queue],
                            window=details,
                        )
                    )
                elif not holds:
                    emitting = False
    corr_findings.sort(key=lambda finding: (finding.line_no, finding.rule_id))
    return corr_findings


def _iso(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def scan(
    events: Iterable[Event],
    rules: list[Rule],
    limit: int = 1000,
    correlation_rules: list[CorrelationRule] | None = None,
    window: float | None = None,
) -> list[Finding]:
    events = list(events)
    base_findings: list[Finding] = []
    for event in events:
        for rule in rules:
            try:
                if not rule.matches(event):
                    continue
            except ConditionError as exc:
                print(f"warning: rule {rule.title} has an unevaluable condition: {exc}", file=sys.stderr)
                continue
            base_findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    level=rule.level,
                    tags=rule.tags,
                    description=rule.description,
                    source=rule.source,
                    line_no=event.line_no,
                    fields={key: value for key, value in sorted(event._fields.items())[:20]},
                    kind="base",
                )
            )

    findings = base_findings[:limit]
    if correlation_rules and len(findings) < limit:
        events_by_line = {event.line_no: event for event in events}
        # Correlations run on the complete base-finding set, so a --limit that
        # truncates base output never silently changes what correlates.
        corr_findings = evaluate_correlations(correlation_rules, base_findings, events_by_line, events, window)
        findings.extend(corr_findings[: limit - len(findings)])
    return findings


def render_text(findings: list[Finding], total_events: int) -> str:
    lines = [f"{total_events} events scanned, {len(findings)} finding(s)"]
    for finding in findings:
        lines.append("")
        lines.append(f"[{finding.level.upper()}] {finding.title}")
        lines.append(f"  rule: {finding.rule_id}")
        lines.append(f"  line: {finding.line_no}")
        if finding.kind == "correlation" and finding.window:
            window = finding.window
            if "distinct" in window:
                lines.append(
                    f"  window: {window['count']} distinct '{window.get('field', '')}' value(s) "
                    f"in {_format_seconds(window['window_seconds'])}, lines {_line_span(finding.event_lines)}"
                )
            else:
                lines.append(
                    f"  window: {window['count']} event(s) in {_format_seconds(window['window_seconds'])}, "
                    f"lines {_line_span(finding.event_lines)}"
                )
            lines.append(f"  span: {window.get('start')} .. {window.get('end')}")
        for key in ("cs-uri-stem", "cs-user-agent", "Image", "CommandLine", "errorCode", "eventName", "userIdentity.arn", "caller"):
            value = finding.fields.get(key.lower())
            if value is not None:
                lines.append(f"  {key}: {value[:120]}")
    return "\n".join(lines)


def _format_seconds(seconds: float) -> str:
    seconds = int(seconds)
    if seconds % 86400 == 0 and seconds >= 86400:
        return f"{seconds // 86400}d"
    if seconds % 3600 == 0 and seconds >= 3600:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0 and seconds >= 60:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def _line_span(lines: list[int]) -> str:
    if not lines:
        return "-"
    if len(lines) == 1 or lines[0] == lines[-1]:
        return str(lines[0])
    return f"{lines[0]}-{lines[-1]} ({len(lines)} events)"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan a log file with agent-hunt rules.")
    parser.add_argument("--log", required=True, type=Path, help="log file to scan")
    parser.add_argument("--format", choices=("nginx", "jsonl"), default="jsonl", help="log format")
    parser.add_argument("--rules", type=Path, default=Path(__file__).resolve().parents[1] / "rules", help="rules directory")
    parser.add_argument("--json", type=Path, dest="json_out", help="write findings as JSON here")
    parser.add_argument("--limit", type=int, default=1000, help="stop after this many findings")
    parser.add_argument(
        "--window",
        default=None,
        help="override the timespan of every correlation rule (e.g. 30s, 10m, 1h)",
    )
    parser.add_argument(
        "--html",
        type=Path,
        dest="html_out",
        help="write a self-contained HTML report here",
    )
    args = parser.parse_args(argv)

    window: float | None = None
    if args.window is not None:
        try:
            window = parse_window(args.window)
        except ValueError as exc:
            parser.error(str(exc))

    if not args.log.is_file():
        parser.error(f"log file not found: {args.log}")
    rules = load_rules(args.rules)
    correlation_rules = load_correlation_rules(args.rules)
    events = list(read_log(args.log, args.format))
    findings = scan(events, rules, limit=args.limit, correlation_rules=correlation_rules, window=window)

    print(render_text(findings, len(events)))
    if args.json_out:
        args.json_out.write_text(
            json.dumps(
                [
                    {
                        "rule_id": f.rule_id,
                        "kind": f.kind,
                        "title": f.title,
                        "level": f.level,
                        "tags": f.tags,
                        "description": f.description,
                        "source": f.source,
                        "line": f.line_no,
                        "fields": f.fields,
                        **({"event_lines": f.event_lines, "window": f.window} if f.kind == "correlation" else {}),
                    }
                    for f in findings
                ],
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
    if args.html_out:
        from src.report import ReportMeta, write_report

        write_report(
            args.html_out,
            findings,
            ReportMeta(
                log_path=str(args.log),
                log_format=args.format,
                events_scanned=len(events),
                window=args.window,
            ),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
