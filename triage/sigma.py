"""Sigma rules: load a directory of Sigma YAML rules and run them against the
records triage ingests.

Sigma (https://github.com/SigmaHQ/sigma) is the open rule format most SOC
detection content is written and shared in. Tools like Chainsaw and Hayabusa
evaluate Sigma rules directly against logs instead of converting them to a
SIEM query first. triage does the same, on a small and explicit subset of the
specification (Sigma rules specification 2.1.0, modifiers appendix 2.1.0):

  detection   maps (fields ANDed), lists of maps (ORed), lists of values
              (ORed), keyword lists, the '|all' keyword map
  values      strings with * and ? wildcards and backslash escapes, numbers,
              booleans, '' and null
  modifiers   contains, startswith, endswith, all, re (with i, m, s),
              cidr, exists, cased
  condition   and, or, not, parentheses, '1 of x*', 'all of x*',
              '1 of them', 'all of them', a list of conditions (ORed)
  logsource   product: triage            native JSON and CSV alerts
              product: suricata          every Suricata eve.json record
              product: suricata + service: <event_type>
                                         only records of that event_type

Anything else (base64, windash, numeric and time modifiers, fieldref, expand,
aggregations with '|', timeframe, correlation rules, rule collections, other
logsources) is reported and the rule is skipped. A rule is never evaluated on
a part of the language this module does not implement.

A rule match becomes an ordinary Alert: the rule title is the signature, the
Sigma level is the severity and the first attack.tXXXX tag is the technique,
so it flows into the existing correlation, scoring and MITRE mapping.

PyYAML is the only dependency, and only for this module:
pip install 'triage[sigma]'.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import mitre
from .models import Alert, Severity
from .parsers import _parse_ts, detect_format

# Sigma level -> triage severity. The two scales line up one to one.
LEVELS: dict[str, Severity] = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s",
                       "cidr", "exists", "cased"}

# Hayabusa does not load these by default either (-D / -u turn them on).
SKIPPED_STATUSES = {"deprecated", "unsupported"}

# Sigma logsource product -> the input formats it describes.
PRODUCTS = {"triage": ("json", "csv"), "suricata": ("suricata",)}

_TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4})(?:\.\d{3})?$", re.IGNORECASE)

Predicate = Callable[[dict], bool]
_MISSING = object()


class SigmaError(ValueError):
    """A rule uses something outside the supported subset, or is malformed."""


@dataclass
class Rule:
    path: str
    title: str
    rule_id: str
    level: str
    status: str
    product: str
    service: str
    tags: list[str]
    techniques: list[str]  # parent technique ids from attack.tXXXX tags, in tag order
    _match: Predicate = field(repr=False)

    @property
    def severity(self) -> Severity:
        return LEVELS[self.level]

    @property
    def technique_id(self) -> str:
        """The technique the alert carries: the first one triage can place on
        the kill chain, else the first one, else none."""
        for t in self.techniques:
            if t in mitre.TECHNIQUES:
                return t
        return self.techniques[0] if self.techniques else ""

    def applies_to(self, source: str) -> bool:
        return self.product == source

    def matches(self, record: dict) -> bool:
        if self.service and str(record.get("event_type", "")).lower() != self.service:
            return False
        return self._match(record)


@dataclass
class Skipped:
    path: str
    reason: str


@dataclass
class RuleSet:
    rules: list[Rule] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)


# ---- loading ----

def _yaml():
    try:
        import yaml
    except ImportError as e:  # pragma: no cover - depends on the environment
        raise RuntimeError("Sigma rules need PyYAML: pip install 'triage[sigma]'") from e
    return yaml


def load_rules(path: str) -> RuleSet:
    """Load every .yml/.yaml file under path (a directory or a single file).

    Rules outside the supported subset land in RuleSet.skipped with the
    reason, they are never half-loaded."""
    yaml = _yaml()
    if os.path.isdir(path):
        files = []
        for root, dirs, names in os.walk(path):
            dirs.sort()
            files += [os.path.join(root, n) for n in sorted(names) if n.endswith((".yml", ".yaml"))]
    elif os.path.isfile(path):
        files = [path]
    else:
        raise OSError(f"no such Sigma rule file or directory: {path}")

    rs = RuleSet()
    for f in files:
        try:
            with open(f, "r", encoding="utf-8") as fh:
                docs = [d for d in yaml.safe_load_all(fh) if d is not None]
        except yaml.YAMLError as e:
            rs.skipped.append(Skipped(f, f"invalid YAML: {str(e).splitlines()[0]}"))
            continue
        if len(docs) != 1:
            rs.skipped.append(Skipped(f, "multi-document rule collections are not supported"
                                      if docs else "empty file"))
            continue
        try:
            rs.rules.append(parse_rule(docs[0], f))
        except SigmaError as e:
            rs.skipped.append(Skipped(f, str(e)))
    return rs


def parse_rule(doc: Any, path: str = "<rule>") -> Rule:
    """Validate one Sigma rule (already parsed from YAML) and compile it."""
    if not isinstance(doc, dict):
        raise SigmaError("not a Sigma rule (top level is not a map)")
    if "correlation" in doc:
        raise SigmaError("correlation rules are not supported")
    if "filter" in doc and "detection" not in doc:
        raise SigmaError("Sigma filters are not supported")
    title = doc.get("title")
    if not isinstance(title, str) or not title.strip():
        raise SigmaError("missing title")
    status = str(doc.get("status", "")).lower()
    if status in SKIPPED_STATUSES:
        raise SigmaError(f"status is {status}")
    level = doc.get("level")
    if not isinstance(level, str) or level.lower() not in LEVELS:
        raise SigmaError(f"level must be one of {', '.join(LEVELS)} (got {level!r}); "
                         "triage needs it to score the alert")
    product, service = _parse_logsource(doc.get("logsource"))
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise SigmaError("missing detection")
    tags = [str(t) for t in (doc.get("tags") or [])]
    techniques: list[str] = []
    for t in tags:
        m = _TECHNIQUE_TAG.match(t)
        if m and m.group(1).upper() not in techniques:
            techniques.append(m.group(1).upper())
    return Rule(
        path=path,
        title=title.strip(),
        rule_id=str(doc.get("id", "")),
        level=level.lower(),
        status=status,
        product=product,
        service=service,
        tags=tags,
        techniques=techniques,
        _match=compile_detection(detection),
    )


def _parse_logsource(ls: Any) -> tuple[str, str]:
    if not isinstance(ls, dict):
        raise SigmaError("missing logsource")
    product = str(ls.get("product", "")).lower()
    if product not in PRODUCTS:
        desc = ", ".join(f"{k}: {v}" for k, v in ls.items() if k in ("category", "product", "service"))
        raise SigmaError(f"logsource ({desc or 'empty'}) is not mapped; "
                         f"triage reads product: {' or '.join(PRODUCTS)}")
    if "category" in ls:
        raise SigmaError(f"logsource category {ls['category']!r} is not mapped for product {product}")
    service = str(ls.get("service", "")).lower()
    if service and product != "suricata":
        raise SigmaError(f"logsource service {service!r} is not mapped for product {product}")
    return product, service


# ---- detection ----

def compile_detection(detection: dict) -> Predicate:
    if "condition" not in detection:
        raise SigmaError("detection has no condition")
    if "timeframe" in detection:
        raise SigmaError("timeframe (aggregation) is not supported")
    searches = {}
    for name, body in detection.items():
        if name == "condition":
            continue
        searches[str(name)] = _compile_search(str(name), body)
    cond = detection["condition"]
    conditions = cond if isinstance(cond, list) else [cond]
    if not conditions or not all(isinstance(c, str) for c in conditions):
        raise SigmaError("condition must be a string or a list of strings")
    preds = [_ConditionParser(c, searches).parse() for c in conditions]
    if len(preds) == 1:
        return preds[0]
    return lambda r: any(p(r) for p in preds)


def _compile_search(name: str, body: Any) -> Predicate:
    if isinstance(body, dict):
        return _compile_map(name, body)
    if isinstance(body, list) and body:
        if all(isinstance(x, dict) for x in body):
            maps = [_compile_map(name, x) for x in body]
            return lambda r: any(m(r) for m in maps)
        if all(_is_scalar(x) and x is not None for x in body):
            kws = [_wildcard(_to_str(x), contains=True) for x in body]
            return lambda r: any(_keyword_hit(r, k) for k in kws)
        raise SigmaError(f"search {name!r} mixes maps and values")
    raise SigmaError(f"search {name!r} must be a map or a non-empty list")


def _compile_map(name: str, body: dict) -> Predicate:
    if not body:
        raise SigmaError(f"search {name!r} is an empty map")
    preds = []
    for key, value in body.items():
        key = str(key)
        if key.startswith("|"):
            preds.append(_compile_keyword_map(name, key, value))
        else:
            preds.append(_compile_field(key, value))
    return lambda r: all(p(r) for p in preds)


def _compile_keyword_map(name: str, key: str, value: Any) -> Predicate:
    if key != "|all":
        raise SigmaError(f"keyword modifier {key!r} in search {name!r} is not supported")
    if not isinstance(value, list) or len(value) < 2 or not all(_is_scalar(v) and v is not None for v in value):
        raise SigmaError(f"'|all' in search {name!r} needs a list of at least two values")
    kws = [_wildcard(_to_str(v), contains=True) for v in value]
    return lambda r: all(_keyword_hit(r, k) for k in kws)


def _compile_field(key: str, value: Any) -> Predicate:
    parts = key.split("|")
    fname, mods = parts[0], parts[1:]
    if not fname:
        raise SigmaError(f"empty field name in {key!r}")
    unsupported = sorted({m for m in mods if m not in SUPPORTED_MODIFIERS})
    if unsupported:
        raise SigmaError(f"unsupported modifier(s) {', '.join(unsupported)} on field {fname}")
    if len(set(mods)) != len(mods):
        raise SigmaError(f"repeated modifier on field {fname}")
    mset = set(mods)

    # exists: field presence only, takes a boolean, nothing else.
    if "exists" in mset:
        if mset != {"exists"} or not isinstance(value, bool):
            raise SigmaError(f"{key}: exists takes true or false and no other modifier")
        want = value
        return lambda r: (_resolve(r, fname) is not _MISSING) == want

    position = mset & {"contains", "startswith", "endswith"}
    if len(position) > 1:
        raise SigmaError(f"{key}: contains, startswith and endswith are exclusive")
    if mset & {"i", "m", "s"} and "re" not in mset:
        raise SigmaError(f"{key}: i, m and s only apply to re")
    if "re" in mset and (mset - {"re", "i", "m", "s", "all"}):
        raise SigmaError(f"{key}: re cannot be combined with {', '.join(sorted(mset - {'re', 'i', 'm', 's', 'all'}))}")
    if "cidr" in mset and (mset - {"cidr", "all"}):
        raise SigmaError(f"{key}: cidr cannot be combined with {', '.join(sorted(mset - {'cidr', 'all'}))}")

    values = value if isinstance(value, list) else [value]
    if not values:
        raise SigmaError(f"{key}: empty value list")
    if "all" in mset and (not isinstance(value, list) or len(value) < 2):
        raise SigmaError(f"{key}: all needs a list of at least two values")
    if any(not _is_scalar(v) for v in values):
        raise SigmaError(f"{key}: values must be strings, numbers, booleans or null")

    # null: the field is absent or null. Alone, no modifier, not in a list.
    if any(v is None for v in values):
        if mods or isinstance(value, list):
            raise SigmaError(f"{key}: null cannot carry a modifier or sit in a list")
        return lambda r: _resolve(r, fname) in (_MISSING, None)

    if "re" in mset:
        flags = (re.IGNORECASE if "i" in mset else 0) | (re.MULTILINE if "m" in mset else 0) \
            | (re.DOTALL if "s" in mset else 0)
        matchers = []
        for v in values:
            try:
                rx = re.compile(_to_str(v), flags)
            except re.error as e:
                raise SigmaError(f"{key}: bad regular expression {v!r}: {e}") from e
            matchers.append(lambda s, rx=rx: rx.search(s) is not None)
    elif "cidr" in mset:
        matchers = []
        for v in values:
            try:
                net = ipaddress.ip_network(_to_str(v), strict=False)
            except ValueError as e:
                raise SigmaError(f"{key}: bad CIDR {v!r}") from e
            matchers.append(lambda s, net=net: _in_net(s, net))
    else:
        cased = "cased" in mset
        matchers = []
        for v in values:
            text = _to_str(v)
            if "contains" in mset:
                text = "*" + text + "*"
            elif "startswith" in mset:
                text = text + "*"
            elif "endswith" in mset:
                text = "*" + text
            rx = _wildcard(text, cased=cased)
            matchers.append(lambda s, rx=rx: rx.fullmatch(s) is not None)

    def field_has(r: dict, m) -> bool:
        return any(m(s) for s in _leaf_strings(_resolve(r, fname)))

    if "all" in mset:
        return lambda r: all(field_has(r, m) for m in matchers)
    return lambda r: any(field_has(r, m) for m in matchers)


# ---- condition ----

class _ConditionParser:
    """Recursive descent over the Sigma condition grammar.

    Precedence, loosest first, as the specification lists it:
    or, and, not, 'x of', parentheses."""

    _TOKEN = re.compile(r"\(|\)|[^\s()]+")

    def __init__(self, text: str, searches: dict[str, Predicate]):
        if "|" in text:
            raise SigmaError("aggregation conditions ('|') are not supported")
        self.text = text
        self.tokens = self._TOKEN.findall(text)
        self.pos = 0
        self.searches = searches

    def parse(self) -> Predicate:
        if not self.tokens:
            raise SigmaError("empty condition")
        p = self._or()
        if self.pos != len(self.tokens):
            raise SigmaError(f"unexpected {self.tokens[self.pos]!r} in condition {self.text!r}")
        return p

    def _peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _kw(self, word: str) -> bool:
        tok = self._peek()
        if tok is not None and tok.lower() == word:
            self.pos += 1
            return True
        return False

    def _or(self) -> Predicate:
        parts = [self._and()]
        while self._kw("or"):
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else (lambda r: any(p(r) for p in parts))

    def _and(self) -> Predicate:
        parts = [self._not()]
        while self._kw("and"):
            parts.append(self._not())
        return parts[0] if len(parts) == 1 else (lambda r: all(p(r) for p in parts))

    def _not(self) -> Predicate:
        if self._kw("not"):
            inner = self._not()
            return lambda r: not inner(r)
        return self._atom()

    def _atom(self) -> Predicate:
        tok = self._peek()
        if tok is None:
            raise SigmaError(f"condition {self.text!r} ends early")
        if tok == "(":
            self.pos += 1
            inner = self._or()
            if self._peek() != ")":
                raise SigmaError(f"missing ')' in condition {self.text!r}")
            self.pos += 1
            return inner
        nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else ""
        if nxt.lower() == "of":
            return self._of()
        if tok.lower() in ("and", "or", "not", "of", "them", ")"):
            raise SigmaError(f"unexpected {tok!r} in condition {self.text!r}")
        self.pos += 1
        if tok not in self.searches:
            raise SigmaError(f"condition uses unknown search {tok!r}")
        return self.searches[tok]

    def _of(self) -> Predicate:
        quant = self.tokens[self.pos].lower()
        self.pos += 2  # quantifier, 'of'
        if quant not in ("1", "all"):
            raise SigmaError(f"'{quant} of' is not supported, only '1 of' and 'all of'")
        target = self._peek()
        if target is None or target in ("(", ")"):
            raise SigmaError(f"'{quant} of' needs a search pattern or 'them'")
        self.pos += 1
        if target.lower() == "them":
            names = list(self.searches)
        else:
            rx = re.compile(".*".join(re.escape(p) for p in target.split("*")))
            names = [n for n in self.searches if rx.fullmatch(n)]
        # Searches starting with '_' are excluded by convention.
        preds = [self.searches[n] for n in names if not n.startswith("_")]
        if not preds:
            raise SigmaError(f"'{quant} of {target}' matches no search")
        if quant == "all":
            return lambda r: all(p(r) for p in preds)
        return lambda r: any(p(r) for p in preds)


# ---- value helpers ----

def _is_scalar(v: Any) -> bool:
    return v is None or isinstance(v, (str, int, float, bool))


def _to_str(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _wildcard(text: str, contains: bool = False, cased: bool = False) -> "re.Pattern[str]":
    """Sigma string -> compiled regex. '*' is any run, '?' one character,
    a backslash escapes '*', '?' and itself, any other backslash is literal."""
    if contains:
        text = "*" + text + "*"
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(re.escape(text[i + 1]))
            i += 2
            continue
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out), re.DOTALL | (0 if cased else re.IGNORECASE))


def _resolve(record: dict, name: str) -> Any:
    """Field lookup: an exact key first, then a dotted path into nested
    objects (alert.signature, http.hostname)."""
    if name in record:
        return record[name]
    cur: Any = record
    for part in name.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


def _leaf_strings(value: Any) -> list[str]:
    """The string forms a field value can match on. A list matches when any
    of its scalar items does; objects and null match nothing."""
    if value is _MISSING or value is None or isinstance(value, dict):
        return []
    if isinstance(value, list):
        return [_to_str(v) for v in value if v is not None and _is_scalar(v)]
    return [_to_str(value)]


def _all_leaves(value: Any):
    if isinstance(value, dict):
        for v in value.values():
            yield from _all_leaves(v)
    elif isinstance(value, list):
        for v in value:
            yield from _all_leaves(v)
    elif value is not None:
        yield _to_str(value)


def _keyword_hit(record: dict, rx: "re.Pattern[str]") -> bool:
    """Keyword search: anywhere in any value of the record."""
    return any(rx.fullmatch(s) for s in _all_leaves(record))


def _in_net(s: str, net) -> bool:
    try:
        return ipaddress.ip_address(s) in net
    except ValueError:
        return False


# ---- running rules over an input file ----

def read_records(path: str, fmt: str = "auto") -> tuple[str, list[dict]]:
    """Return (product, records) for an input file. Unlike the alert parsers,
    Suricata records of every event_type are kept: a Sigma rule can match a
    flow, http or dns record that raised no IDS alert."""
    fmt = detect_format(path, fmt)
    if fmt == "json":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            raise ValueError("expected a JSON array of alert objects")
        return "triage", [r for r in data if isinstance(r, dict)]
    if fmt == "csv":
        with open(path, "r", encoding="utf-8", newline="") as f:
            return "triage", list(csv.DictReader(f))
    records = []
    with open(path, "r", encoding="utf-8") as f:
        for n, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError as e:
                raise ValueError(f"bad JSON on line {n}: {e}") from e
    return "suricata", records


@dataclass
class Detection:
    index: int     # position of the matched record in the input
    rule: Rule
    alert: Alert


def run(rules: list[Rule], source: str, records: list[dict]) -> list[Detection]:
    """Evaluate every applicable rule on every record, in input order."""
    active = [r for r in rules if r.applies_to(source)]
    out = []
    for i, rec in enumerate(records):
        for rule in active:
            if rule.matches(rec):
                out.append(Detection(i, rule, to_alert(rule, rec, source)))
    return out


def to_alert(rule: Rule, rec: dict, source: str) -> Alert:
    if "timestamp" not in rec:
        raise ValueError(f"record matched Sigma rule {rule.title!r} but has no timestamp")
    if source == "suricata":
        host = rec.get("host") or rec.get("dest_ip", "unknown")
        src, dst = rec.get("src_ip", ""), rec.get("dest_ip", "")
    else:
        host = rec.get("host", "unknown")
        src, dst = rec.get("src_ip", "") or "", rec.get("dst_ip", "") or ""
    return Alert(
        timestamp=_parse_ts(str(rec["timestamp"])),
        source_host=str(host),
        signature=rule.title,
        severity=rule.severity,
        technique_id=rule.technique_id,
        category="sigma",
        src_ip=str(src),
        dst_ip=str(dst),
        raw=json.dumps(rec, separators=(",", ":"))[:500],
        sigma={"rule_id": rule.rule_id, "title": rule.title, "level": rule.level,
               "tags": list(rule.tags), "file": rule.path},
    )
