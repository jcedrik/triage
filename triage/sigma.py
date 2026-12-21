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
import stat
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Optional

from . import mitre
from .models import Alert, Severity
from .parsers import _parse_ts, detect_format, eve_records

# Sigma level -> triage severity. The two scales line up one to one.
LEVELS: dict[str, Severity] = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

# |re runs on at most this many characters of a field value.
RE_INPUT_CAP = 64 * 1024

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


MAX_RULE_BYTES = 1024 * 1024


def _strict_loader():
    """yaml.SafeLoader that also refuses aliases (no billion-laughs through
    tags or logsource) and duplicate keys (YAML would keep the last one
    silently, which changes what the rule means)."""
    yaml = _yaml()

    class StrictLoader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.events.AliasEvent):
                mark = self.peek_event().start_mark
                raise yaml.composer.ComposerError(None, None, "YAML aliases are not allowed in rules", mark)
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            seen = set()
            for key_node, _ in node.value:
                key = self.construct_object(key_node, deep=deep)
                try:
                    duplicate = key in seen
                except TypeError:  # unhashable key, the base class reports it
                    continue
                if duplicate:
                    raise yaml.constructor.ConstructorError(
                        None, None, f"duplicate key {key!r}", key_node.start_mark)
                seen.add(key)
            return super().construct_mapping(node, deep=deep)

    return yaml, StrictLoader


def _read_rule_file(f: str) -> str:
    """Regular files only (a FIFO named x.yml would block forever), at most
    MAX_RULE_BYTES, UTF-8."""
    fd = os.open(f, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise SigmaError("not a regular file")
        data = fh.read(MAX_RULE_BYTES + 1)
    if len(data) > MAX_RULE_BYTES:
        raise SigmaError(f"larger than {MAX_RULE_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise SigmaError(f"not UTF-8: {e.reason} at byte {e.start}") from e


def load_rules(path: str) -> RuleSet:
    """Load every .yml/.yaml file under path (a directory or a single file).

    Rules outside the supported subset land in RuleSet.skipped with the
    reason, they are never half-loaded. Rule files are treated as trusted
    configuration, like code: load rules you have read."""
    yaml, loader = _strict_loader()
    if os.path.isdir(path):
        files = []
        for root, dirs, names in os.walk(path):
            dirs.sort()
            files += [os.path.join(root, n) for n in sorted(names) if n.endswith((".yml", ".yaml"))]
    elif os.path.exists(path):
        files = [path]
    else:
        raise OSError(f"no such Sigma rule file or directory: {path}")

    rs = RuleSet()
    for f in files:
        try:
            text = _read_rule_file(f)
            docs = [d for d in yaml.load_all(text, Loader=loader) if d is not None]
        except SigmaError as e:
            rs.skipped.append(Skipped(f, str(e)))
            continue
        except OSError as e:
            rs.skipped.append(Skipped(f, f"cannot read: {e.strerror or e}"))
            continue
        except yaml.YAMLError as e:
            rs.skipped.append(Skipped(f, f"invalid YAML: {str(e).splitlines()[0]}"))
            continue
        except RecursionError:
            rs.skipped.append(Skipped(f, "YAML nested too deeply"))
            continue
        if len(docs) != 1:
            rs.skipped.append(Skipped(f, "multi-document rule collections are not supported"
                                      if docs else "empty file"))
            continue
        try:
            rs.rules.append(parse_rule(docs[0], f))
        except SigmaError as e:
            rs.skipped.append(Skipped(f, str(e)))
        except RecursionError:
            rs.skipped.append(Skipped(f, "detection or condition nested too deeply"))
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
    if any(unicodedata.category(c) == "Cc" for c in title):
        # The title is printed to the terminal and into KQL comments.
        raise SigmaError("title contains control characters")
    rule_id = doc.get("id", "")
    if not isinstance(rule_id, str):
        raise SigmaError("id must be a string")
    raw_tags = doc.get("tags") or []
    if not isinstance(raw_tags, list) or not all(isinstance(t, str) for t in raw_tags):
        raise SigmaError("tags must be a list of strings")
    status = doc.get("status", "")
    if not isinstance(status, str):
        raise SigmaError("status must be a string")
    status = status.lower()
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
    tags = list(raw_tags)
    techniques: list[str] = []
    for t in tags:
        m = _TECHNIQUE_TAG.match(t)
        if m and m.group(1).upper() not in techniques:
            techniques.append(m.group(1).upper())
    return Rule(
        path=path,
        title=title.strip(),
        rule_id=rule_id,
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
    if not all(isinstance(v, str) for k, v in ls.items() if k in ("category", "product", "service")):
        raise SigmaError("logsource category, product and service must be strings")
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
            kws = [_Glob(_to_str(x), lead=True, trail=True) for x in body]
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
    kws = [_Glob(_to_str(v), lead=True, trail=True) for v in value]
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
            # Rule regexes are trusted like code, field values are not: cap
            # how much of a field a pattern is run on.
            matchers.append(lambda s, rx=rx: rx.search(s[:RE_INPUT_CAP]) is not None)
    elif "cidr" in mset:
        matchers = []
        for v in values:
            try:
                net = ipaddress.ip_network(_to_str(v), strict=False)
            except ValueError as e:
                raise SigmaError(f"{key}: bad CIDR {v!r}") from e
            matchers.append(lambda s, net=net: _in_net(s, net))
    else:
        # The implicit wildcards of contains/startswith/endswith are added
        # after escapes are read, so the backslash that ends a value such as
        # C:\Windows\ stays a literal backslash.
        lead = bool(mset & {"contains", "endswith"})
        trail = bool(mset & {"contains", "startswith"})
        matchers = [_Glob(_to_str(v), lead=lead, trail=trail, cased="cased" in mset).match for v in values]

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


_STAR = object()
_QMARK = object()
_NUMBER = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")


def _as_number(s: str) -> Optional[Decimal]:
    if not _NUMBER.fullmatch(s):
        return None
    try:
        return Decimal(s)
    except InvalidOperation:  # pragma: no cover - the regex already filters
        return None


def _sigma_tokens(text: str) -> list:
    """Read a Sigma string: '*' is any run, '?' one character, a backslash
    escapes '*', '?' and itself, any other backslash is a literal one."""
    out: list = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(text[i + 1])
            i += 2
            continue
        out.append(_STAR if c == "*" else _QMARK if c == "?" else c)
        i += 1
    return out


class _Glob:
    """A Sigma string value, matched without regex backtracking.

    The value is cut on its '*' wildcards into segments of literal
    characters and '?'. Each segment has a fixed length, so it compiles to a
    regex with no quantifier. The first segment must sit at the start and the
    last at the end (unless the value starts or ends with '*'); the ones in
    between are found left to right with a leftmost search, which is enough
    for '*' and keeps the cost linear in the number of segments instead of
    exponential in the number of stars.

    A value with no wildcard that reads as a number also matches a field that
    reads as the same number (1.0 and 1)."""

    def __init__(self, text: str, lead: bool = False, trail: bool = False, cased: bool = False):
        tokens = _sigma_tokens(text)
        wild = any(t is _STAR or t is _QMARK for t in tokens)
        if lead:
            tokens.insert(0, _STAR)
        if trail:
            tokens.append(_STAR)
        flags = re.DOTALL | (0 if cased else re.IGNORECASE)
        segments: list[list] = [[]]
        for t in tokens:
            if t is _STAR:
                segments.append([])
            else:
                segments[-1].append(t)
        self.segments = [
            (len(seg), re.compile("".join("." if t is _QMARK else re.escape(t) for t in seg), flags))
            for seg in segments
        ]
        self.number = None if (wild or lead or trail) else _as_number(text)

    def match(self, s: str) -> bool:
        if self.number is not None:
            n = _as_number(s)
            if n is not None:
                return n == self.number
        segs = self.segments
        if len(segs) == 1:
            return segs[0][1].fullmatch(s) is not None
        first_len, first = segs[0]
        pos = 0
        if first_len:
            if first.match(s) is None:
                return False
            pos = first_len
        for length, rx in segs[1:-1]:
            if length:
                m = rx.search(s, pos)
                if m is None:
                    return False
                pos = m.end()
        last_len, last = segs[-1]
        if last_len:
            start = len(s) - last_len
            return start >= pos and last.fullmatch(s, start) is not None
        return True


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


def _keyword_hit(record: dict, glob: _Glob) -> bool:
    """Keyword search: anywhere in any value of the record."""
    return any(glob.match(s) for s in _all_leaves(record))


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
        # Same check as parsers.parse_json, so record i here is alert i there.
        for i, r in enumerate(data):
            if not isinstance(r, dict):
                raise ValueError(f"bad alert at index {i}: not a JSON object")
        return "triage", data
    if fmt == "csv":
        with open(path, "r", encoding="utf-8", newline="") as f:
            return "triage", list(csv.DictReader(f))
    return "suricata", [ev for _, ev in eve_records(path)]


@dataclass
class Detection:
    index: int     # position of the matched record in the input
    rule: Rule
    alert: Alert


def run(rules: list[Rule], source: str, records: list[dict],
        origin: Optional[str] = None) -> list[Detection]:
    """Evaluate every applicable rule on every record, in input order.

    origin is the path the records were read from (the one given to
    read_records). With it, each Sigma alert points at its input record, so
    the scorer can tell it apart from a second event; without it, each Sigma
    alert counts as its own event, as before.
    """
    active = [r for r in rules if r.applies_to(source)]
    real = os.path.realpath(origin) if origin else None
    out = []
    for i, rec in enumerate(records):
        for rule in active:
            if rule.matches(rec):
                alert = to_alert(rule, rec, source)
                if real is not None:
                    alert.record = (real, i)
                out.append(Detection(i, rule, alert))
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
