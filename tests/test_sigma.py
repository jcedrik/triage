"""Tests for the Sigma engine: every supported modifier, the condition
grammar, the rules that must be skipped instead of mis-evaluated, and the
shipped rules firing on the repo samples."""

import json
from datetime import datetime

import pytest

from triage import cli, sigma
from triage.correlator import Correlator
from triage.models import Alert, Severity
from triage.parsers import load
from triage.scorer import score_all
from triage.sigma import SigmaError, parse_rule

pytest.importorskip("yaml")

REC = {
    "timestamp": "2026-06-13T02:15:09",
    "host": "web-01",
    "signature": "Web Shell upload via POST",
    "src_ip": "203.0.113.9",
    "dst_ip": "10.0.0.5",
    "dest_port": 80,
    "empty": "",
    "nothing": None,
    "path": "C:\\Windows\\*\\cmd.exe",
    "multiline": "first line\nsecond line",
    "alert": {"signature": "ET WEB_SERVER WebShell", "metadata": {"mitre_technique_id": ["T1505.003", "T1059"]}},
}


def rule(detection, **kw):
    doc = {"title": "test rule", "level": "high", "logsource": {"product": "triage"}, "detection": detection}
    doc.update(kw)
    return parse_rule(doc)


def hit(selection, record=REC):
    return rule({"sel": selection, "condition": "sel"}).matches(record)


def skip_reason(detection=None, **kw):
    with pytest.raises(SigmaError) as e:
        rule(detection or {"sel": {"host": "x"}, "condition": "sel"}, **kw)
    return str(e.value)


# ---- values ----

def test_plain_value_is_whole_field_and_case_insensitive():
    assert hit({"host": "WEB-01"})
    assert not hit({"host": "web"})


def test_wildcards_star_and_question_mark():
    assert hit({"host": "web-*"})
    assert hit({"host": "web-0?"})
    assert not hit({"host": "web-?"})


def test_escaped_wildcard_is_literal():
    assert hit({"path": "C:\\Windows\\\\*\\cmd.exe"})  # \\* : backslash then wildcard
    assert hit({"path": "C:\\Windows\\\\\\*\\cmd.exe"})  # \\\* : backslash then a literal star
    assert not hit({"host": "web\\*"})  # \* is a literal star, the host has none


def test_numbers_compare_as_strings():
    assert hit({"dest_port": 80})
    assert hit({"dest_port": "80"})


def test_list_of_values_is_or():
    assert hit({"host": ["db-02", "web-01"]})
    assert not hit({"host": ["db-02", "ws-14"]})


def test_map_is_and():
    assert hit({"host": "web-01", "dest_port": 80})
    assert not hit({"host": "web-01", "dest_port": 443})


def test_list_of_maps_is_or():
    assert hit([{"host": "nope"}, {"dest_port": 80}])


def test_empty_string_and_null():
    assert hit({"empty": ""})
    assert hit({"nothing": None})
    assert hit({"not_in_record": None})
    assert not hit({"host": None})


def test_dotted_field_and_list_valued_field():
    assert hit({"alert.signature": "ET WEB_SERVER WebShell"})
    assert hit({"alert.metadata.mitre_technique_id": "T1059"})  # any item of the list
    assert not hit({"alert.metadata": "x"})  # an object never equals a string


# ---- modifiers ----

def test_contains():
    assert hit({"signature|contains": "shell UP"})
    assert not hit({"signature|contains": "ransom"})


def test_startswith():
    assert hit({"signature|startswith": "web shell"})
    assert not hit({"signature|startswith": "shell"})


def test_endswith():
    assert hit({"signature|endswith": "via post"})
    assert not hit({"signature|endswith": "web"})


def test_all_turns_the_list_into_and():
    assert hit({"signature|contains|all": ["web", "post"]})
    assert not hit({"signature|contains|all": ["web", "ransom"]})


def test_re_is_case_sensitive_search():
    assert hit({"signature|re": "Shell up"})
    assert not hit({"signature|re": "shell up"})
    assert hit({"signature|re": "^Web"})


def test_re_i_m_s_flags():
    assert hit({"signature|re|i": "shell up"})
    assert not hit({"multiline|re": "^second"})
    assert hit({"multiline|re|m": "^second"})
    assert not hit({"multiline|re": "line.second"})
    assert hit({"multiline|re|s": "line.second"})


def test_cidr():
    assert hit({"dst_ip|cidr": "10.0.0.0/8"})
    assert hit({"src_ip|cidr": ["10.0.0.0/8", "203.0.113.0/24"]})
    assert not hit({"src_ip|cidr": "10.0.0.0/8"})
    assert not hit({"host|cidr": "10.0.0.0/8"})  # not an address: no match, no crash


def test_exists():
    assert hit({"empty|exists": True})  # present, even if empty
    assert hit({"missing|exists": False})
    assert not hit({"host|exists": False})


def test_cased():
    assert hit({"signature|contains|cased": "Shell"})
    assert not hit({"signature|contains|cased": "shell"})


# ---- condition ----

def _det(cond):
    return {
        "sel_host": {"host": "web-01"},
        "sel_port": {"dest_port": 443},
        "filter_src": {"src_ip|cidr": "203.0.113.0/24"},
        "_helper": {"host": "nope"},
        "condition": cond,
    }


@pytest.mark.parametrize("cond,expected", [
    ("sel_host and sel_port", False),
    ("sel_host or sel_port", True),
    ("sel_host and not filter_src", False),
    ("not sel_port", True),
    ("sel_host or sel_port and _helper", True),        # and binds tighter than or
    ("(sel_port or sel_host) and not filter_src", False),
    ("not sel_port and sel_port", False),              # not binds tighter than and
    ("1 of sel_*", True),
    ("all of sel_*", False),
    ("1 of them", True),
    ("all of them", False),
    ("all of sel_host", True),
    ("sel_host and 1 of filter*", True),
    ("sel_host and not 1 of filter*", False),
    ("_helper", False),                                # named directly, still usable
])
def test_condition_logic(cond, expected):
    assert rule(_det(cond)).matches(REC) is expected


def test_them_skips_underscore_searches():
    det = {"sel": {"host": "web-01"}, "_never": {"host": "nope"}, "condition": "all of them"}
    assert rule(det).matches(REC)


def test_condition_list_is_or():
    det = _det(["sel_port", "sel_host"])
    assert rule(det).matches(REC)


def test_keywords_list_and_all_map():
    assert hit(["ransomware", "webshell"])  # anywhere in any value, nested included
    assert hit({"|all": ["WebShell", "203.0.113.9"]})
    assert not hit({"|all": ["WebShell", "ransomware"]})


# ---- skipped, never mis-evaluated ----

@pytest.mark.parametrize("selection,needle", [
    ({"cmd|base64offset|contains": "x"}, "unsupported modifier(s) base64offset"),
    ({"cmd|windash|contains": "-x"}, "unsupported modifier(s) windash"),
    ({"bytes|gt": 5}, "unsupported modifier(s) gt"),
    ({"a|fieldref": "b"}, "unsupported modifier(s) fieldref"),
    ({"host|i": "x"}, "only apply to re"),
    ({"host|re|contains": "x"}, "re cannot be combined"),
    ({"host|contains|startswith": "x"}, "exclusive"),
    ({"host|contains|all": "x"}, "all needs a list"),
    ({"host": ["x", None]}, "null cannot"),
    ({"host|exists": "yes"}, "exists takes true or false"),
    ({"host|re": "("}, "bad regular expression"),
    ({"src_ip|cidr": "not-a-net"}, "bad CIDR"),
    ({"|contains": ["a", "b"]}, "keyword modifier"),
])
def test_unsupported_or_invalid_selection_is_rejected(selection, needle):
    assert needle in skip_reason({"sel": selection, "condition": "sel"})


@pytest.mark.parametrize("detection,needle", [
    ({"sel": {"host": "x"}, "condition": "sel | count() by src_ip > 5"}, "aggregation"),
    ({"sel": {"host": "x"}, "timeframe": "5m", "condition": "sel"}, "timeframe"),
    ({"sel": {"host": "x"}, "condition": "sel and other"}, "unknown search 'other'"),
    ({"sel": {"host": "x"}, "condition": "2 of sel*"}, "'2 of' is not supported"),
    ({"sel": {"host": "x"}, "condition": "1 of filter*"}, "matches no search"),
    ({"sel": {"host": "x"}, "condition": "(sel"}, "missing ')'"),
    ({"sel": {"host": "x"}}, "no condition"),
])
def test_unsupported_condition_is_rejected(detection, needle):
    assert needle in skip_reason(detection)


def test_rule_metadata_is_checked():
    assert "level" in skip_reason(level="severe")
    assert "status is deprecated" in skip_reason(status="deprecated")
    assert "not mapped" in skip_reason(logsource={"category": "process_creation", "product": "windows"})
    assert "category" in skip_reason(logsource={"product": "suricata", "category": "dns"})


def test_load_rules_reports_each_skipped_file(tmp_path):
    (tmp_path / "good.yml").write_text(
        "title: good\nlevel: low\nlogsource: {product: triage}\n"
        "detection: {sel: {host: x}, condition: sel}\n")
    (tmp_path / "b64.yml").write_text(
        "title: b64\nlevel: low\nlogsource: {product: triage}\n"
        "detection: {sel: {cmd|base64offset|contains: x}, condition: sel}\n")
    (tmp_path / "collection.yml").write_text("title: a\n---\ntitle: b\n")
    (tmp_path / "broken.yml").write_text("title: [unclosed\n")
    (tmp_path / "notes.txt").write_text("ignored, not a rule")
    rs = sigma.load_rules(str(tmp_path))
    assert [r.title for r in rs.rules] == ["good"]
    reasons = {s.path.rsplit("/", 1)[-1]: s.reason for s in rs.skipped}
    assert set(reasons) == {"b64.yml", "collection.yml", "broken.yml"}
    assert "base64offset" in reasons["b64.yml"]
    assert "multi-document" in reasons["collection.yml"]
    assert "invalid YAML" in reasons["broken.yml"]


def test_suricata_service_is_an_event_type_precondition():
    r = rule({"sel": {"src_ip": "203.0.113.9"}, "condition": "sel"},
             logsource={"product": "suricata", "service": "http"})
    assert r.matches({"event_type": "http", "src_ip": "203.0.113.9"})
    assert not r.matches({"event_type": "alert", "src_ip": "203.0.113.9"})
    assert r.applies_to("suricata") and not r.applies_to("triage")


# ---- rule -> alert -> incident ----

def test_tags_give_level_and_parent_technique():
    r = rule({"sel": {"host": "web-01"}, "condition": "sel"}, id="abc", level="Critical",
             tags=["attack.persistence", "attack.t9999", "attack.t1505.003"])
    assert r.techniques == ["T9999", "T1505"]
    assert r.technique_id == "T1505"  # the first one triage can place on the kill chain
    alert = sigma.to_alert(r, REC, "triage")
    assert alert.severity == Severity.CRITICAL
    assert alert.signature == "test rule"
    assert alert.category == "sigma"
    assert alert.sigma["rule_id"] == "abc"
    assert alert.sigma["tags"][0] == "attack.persistence"
    assert "sigma" in alert.to_dict()
    assert "sigma" not in load("samples/alerts.json")[0].to_dict()


def test_shipped_rules_all_load():
    rs = sigma.load_rules("rules")
    assert rs.skipped == []
    assert len(rs.rules) == 7
    assert all(r.techniques and r.rule_id for r in rs.rules)


def test_shipped_rules_fire_on_eve_sample_including_a_non_alert_record():
    rs = sigma.load_rules("rules")
    source, records = sigma.read_records("samples/eve.json")
    hits = sigma.run(rs.rules, source, records)
    titles = {d.rule.title for d in hits}
    assert len(hits) == 4
    assert "Offensive Tool User Agent In Suricata HTTP Logs" in titles
    http_hit = next(d for d in hits if records[d.index]["event_type"] == "http")
    assert http_hit.alert.source_host == "10.0.0.5"
    assert http_hit.alert.technique_id == "T1190"


def test_sigma_alerts_join_the_incident_and_the_score():
    rs = sigma.load_rules("rules")
    alerts = load("samples/alerts.json")
    source, records = sigma.read_records("samples/alerts.json")
    hits = sigma.run(rs.rules, source, records)
    assert len(hits) == 3
    incidents = Correlator().correlate(alerts + [d.alert for d in hits])
    score_all(incidents)
    db = next(i for i in incidents if i.host == "db-02")
    assert any(a.sigma for a in db.alerts)
    assert "Credential Access" in db.tactics


def test_cli_with_sigma(capsys):
    assert cli.main(["samples/eve.json", "--sigma", "rules", "--quiet"]) == 1
    err = capsys.readouterr().err
    assert "7 rules loaded, 0 skipped" in err
    assert "4 matches from 4 rules" in err


def test_cli_min_level_and_skip_report(tmp_path, capsys):
    (tmp_path / "b64.yml").write_text(
        "title: b64\nlevel: low\nlogsource: {product: triage}\n"
        "detection: {sel: {cmd|base64|contains: x}, condition: sel}\n")
    assert cli.main(["samples/alerts.csv", "--sigma", str(tmp_path), "--quiet"]) == 1
    assert "skipped" in capsys.readouterr().err
    out = tmp_path / "r.json"
    cli.main(["samples/eve.json", "--sigma", "rules", "--sigma-min-level", "critical",
              "--quiet", "--json", str(out)])
    err = capsys.readouterr().err
    assert "5 below --sigma-min-level" in err
    data = json.loads(out.read_text())
    sigma_alerts = [a for i in data["incidents"] for a in i["alerts"] if "sigma" in a]
    assert [a["sigma"]["level"] for a in sigma_alerts] == ["critical"]


# ---- review fixes: escapes before implicit wildcards, no backtracking ----

WIN = {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "copy x C:\\Users\\a\\AppData\\Local\\Temp\\y"}


def test_trailing_backslash_with_startswith_and_contains():
    assert hit({"Image|startswith": "C:\\Windows\\"}, WIN)
    assert not hit({"Image|startswith": "C:\\Windows\\Temp\\"}, WIN)
    assert hit({"CommandLine|contains": "\\Temp\\"}, WIN)
    assert not hit({"Image|contains": "\\Temp\\"}, WIN)
    assert hit({"Image|endswith": "\\cmd.exe"}, WIN)


def test_keyword_with_trailing_backslash():
    assert hit(["\\Temp\\"], WIN)
    assert not hit(["\\Temp\\"], {"CommandLine": "C:\\Tempo"})


def test_wildcards_do_not_backtrack_on_long_fields():
    import time
    rec = {"f": "a" * 10_000}
    start = time.perf_counter()
    assert not hit({"f|contains": "a*b*c"}, rec)
    assert not hit({"f": "*a*a*a*a*b"}, rec)
    assert hit({"f": "a*a*a*a*a"}, rec)
    assert time.perf_counter() - start < 0.1


def test_numbers_compare_numerically_when_both_are_numbers():
    assert hit({"dest_port": "80.0"})
    assert hit({"dest_port": 80.0})
    assert not hit({"id": "12345678901234567891"}, {"id": "12345678901234567890"})  # no float rounding
    assert not hit({"dest_port": "8*"}, {"dest_port": "90"})
    assert hit({"dest_port": "8?"})


def test_re_input_is_capped():
    rec = {"f": "a" * (sigma.RE_INPUT_CAP + 10) + "X"}
    assert not hit({"f|re": "X"}, rec)
    assert hit({"f|re": "^a+$"}, rec)  # sees only the capped prefix


# ---- review fixes: hostile or broken rule files are skipped ----

GOOD = "title: t\nlevel: low\nlogsource: {product: triage}\ndetection: {sel: {host: x}, condition: sel}\n"


def _skips(tmp_path, name, content):
    p = tmp_path / name
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(content)
    rs = sigma.load_rules(str(p))
    assert rs.rules == []
    return rs.skipped[0].reason


def test_yaml_aliases_and_duplicate_keys_are_rejected(tmp_path):
    alias = "a: &x [lol, lol]\n" + GOOD + "tags: [*x, *x]\n"
    assert "aliases" in _skips(tmp_path, "alias.yml", alias)
    dup = GOOD + "level: critical\n"
    assert "duplicate key 'level'" in _skips(tmp_path, "dup.yml", dup)
    dup_field = GOOD.replace("{host: x}", "{host: x, host: y}")
    assert "duplicate key 'host'" in _skips(tmp_path, "dupf.yml", dup_field)


def test_bad_types_and_titles_are_rejected(tmp_path):
    assert "tags must be a list of strings" in _skips(tmp_path, "t.yml", GOOD + "tags: attack.t1110\n")
    assert "tags must be a list of strings" in _skips(tmp_path, "t2.yml", GOOD + "tags: [{a: b}]\n")
    assert "id must be a string" in _skips(tmp_path, "i.yml", GOOD + "id: [1, 2]\n")
    ctrl = GOOD.replace("title: t", 'title: "evil\\x1b[2Jtitle"')
    assert "control characters" in _skips(tmp_path, "c.yml", ctrl)


def test_unreadable_or_oversized_files_are_skipped(tmp_path):
    assert "not UTF-8" in _skips(tmp_path, "latin.yml", GOOD.encode() + b"description: caf\xe9\n")
    big = GOOD + "description: '" + "x" * (sigma.MAX_RULE_BYTES + 1) + "'\n"
    assert "larger than" in _skips(tmp_path, "big.yml", big)
    deep = GOOD.replace("condition: sel", "condition: '" + "(" * 5000 + "sel" + ")" * 5000 + "'")
    assert "nested too deeply" in _skips(tmp_path, "deep.yml", deep)


@pytest.mark.skipif(not hasattr(__import__("os"), "mkfifo"), reason="needs a POSIX FIFO")
def test_fifo_named_like_a_rule_does_not_block(tmp_path):
    import os
    os.mkfifo(tmp_path / "x.yml")
    (tmp_path / "ok.yml").write_text(GOOD)
    rs = sigma.load_rules(str(tmp_path))
    assert [r.title for r in rs.rules] == ["t"]
    assert rs.skipped[0].reason == "not a regular file"


def test_cli_singular_applies(capsys):
    cli.main(["samples/alerts.csv", "--sigma", "rules/triage/triage_c2_beacon_to_external_destination.yml", "--quiet"])
    assert "1 applies to triage input; 1 match from 1 rule" in capsys.readouterr().err


def test_bench_rules_cannot_see_labels(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("bench_evaluate", "bench/evaluate.py")
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    (tmp_path / "cheat.yml").write_text(GOOD.replace("{host: x}", "{label: attack}"))
    res = ev.evaluate("bench/data/week.json", 30, True, sigma_path=str(tmp_path))
    assert res["sigma_matches"] == 0



# ---- a Sigma match on an already alerted record adds no signature for the single-stage cap ----

_LONE_HIGH = {"timestamp": "2026-06-13T02:00:00", "host": "db-01",
              "signature": "Large outbound transfer", "severity": "high",
              "technique_id": "T1041", "src_ip": "10.0.0.9"}


def _rule(title, rule_id, selection, logsource="{product: triage}", tag="attack.t1041"):
    return f"""
title: {title}
id: {rule_id}
status: test
logsource: {logsource}
detection:
  sel: {selection}
  condition: sel
level: high
tags: [attack.exfiltration, {tag}]
"""


_ANY_DB = _rule("Outbound transfer from a database host",
                "6f1c6a52-0a43-4d0e-9a55-3a5b9f7f1d10", "{host|startswith: db-}")


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def _rules(tmp_path, *texts):
    rd = tmp_path / "rules"
    rd.mkdir(exist_ok=True)
    for stale in rd.iterdir():
        stale.unlink()
    for n, t in enumerate(texts):
        (rd / f"r{n}.yml").write_text(t)
    rs = sigma.load_rules(str(rd))
    assert rs.skipped == []
    return rs.rules


def _score(alerts):
    incidents = Correlator().correlate(alerts)
    score_all(incidents)
    return incidents


def _run(tmp_path, records, *rule_texts, origin=True):
    src = _write(tmp_path, "alerts.json", json.dumps(records))
    alerts = load(src)
    source, recs = sigma.read_records(src)
    hits = sigma.run(_rules(tmp_path, *rule_texts), source, recs, origin=src if origin else None)
    return alerts, [d.alert for d in hits]


def _two_nights(tmp_path, *rule_texts):
    second = dict(_LONE_HIGH, timestamp="2026-06-13T02:05:00")
    return _run(tmp_path, [_LONE_HIGH, second], *rule_texts)


_NIGHT_1 = _rule("Transfer A", "6f1c6a52-0a43-4d0e-9a55-3a5b9f7f1d11", "{timestamp: '2026-06-13T02:00:00'}")
_NIGHT_2 = _rule("Transfer B", "6f1c6a52-0a43-4d0e-9a55-3a5b9f7f1d12", "{timestamp: '2026-06-13T02:05:00'}")


def test_sigma_on_the_same_record_keeps_the_single_stage_cap(tmp_path):
    alerts, hits = _run(tmp_path, [_LONE_HIGH], _ANY_DB)
    [inc] = _score(alerts + hits)
    assert len({a.signature for a in inc.alerts}) == 2  # two names, one event
    assert inc.risk_score == 59
    assert inc.severity == Severity.MEDIUM


def test_without_an_origin_each_sigma_alert_is_its_own_event(tmp_path):
    alerts, hits = _run(tmp_path, [_LONE_HIGH], _ANY_DB, origin=False)
    [inc] = _score(alerts + hits)
    assert inc.risk_score > 59  # the previous behaviour, kept for callers that opt out


def test_alert_order_does_not_change_the_score(tmp_path):
    for rules in ((_ANY_DB,), (_NIGHT_1,), (_NIGHT_1, _NIGHT_2)):
        alerts, hits = _two_nights(tmp_path, *rules)
        [a] = _score(alerts + hits)
        alerts, hits = _two_nights(tmp_path, *rules)
        [b] = _score(hits + alerts)
        assert a.risk_score == b.risk_score == 59


def test_more_sigma_matches_never_lower_the_score(tmp_path):
    alerts, hits = _two_nights(tmp_path, _NIGHT_1)
    [one] = _score(alerts + hits)
    alerts, hits = _two_nights(tmp_path, _ANY_DB)
    [both] = _score(alerts + hits)
    assert both.risk_score >= one.risk_score


def test_sigma_hits_on_alerted_records_do_not_lift_the_cap(tmp_path):
    # Same IDS signature twice, a different Sigma rule on each line: every
    # Sigma hit sits on a line that already raised the same alert, so this is
    # the backup job seen twice. Main scored it 68; the cap keeps it at 59.
    alerts, hits = _two_nights(tmp_path, _NIGHT_1, _NIGHT_2)
    assert len(hits) == 2
    [inc] = _score(alerts + hits)
    assert inc.risk_score == 59


def test_two_sigma_rules_on_one_alerted_record_keep_the_cap(tmp_path):
    rule_b = _rule("Database egress", "6f1c6a52-0a43-4d0e-9a55-3a5b9f7f1d14", "{host: db-01}")
    alerts, hits = _run(tmp_path, [_LONE_HIGH], _ANY_DB, rule_b)
    assert len(hits) == 2
    [inc] = _score(alerts + hits)
    assert inc.risk_score == 59


def test_a_sigma_rule_with_another_tactic_still_lifts_the_cap(tmp_path):
    other = _rule("Credential access from a database host", "6f1c6a52-0a43-4d0e-9a55-3a5b9f7f1d15",
                  "{host|startswith: db-}", tag="attack.t1003")
    alerts, hits = _run(tmp_path, [_LONE_HIGH], other)
    [inc] = _score(alerts + hits)
    assert inc.risk_score > 59


def test_same_signature_on_two_records_is_still_one_signature(tmp_path):
    alerts, hits = _two_nights(tmp_path, _ANY_DB)
    [inc] = _score(alerts + hits)
    assert inc.risk_score == 59  # a backup job seen twice stays capped


def test_sigma_on_a_record_without_an_ids_alert_lifts_the_cap(tmp_path):
    lines = [
        {"timestamp": "2026-06-13T02:00:00", "event_type": "alert", "dest_ip": "10.0.0.5",
         "src_ip": "10.9.9.9", "alert": {"signature": "ET EXFIL transfer", "severity": 2,
                                          "metadata": {"mitre_technique_id": ["T1041"]}}},
        {"timestamp": "2026-06-13T02:00:30", "event_type": "http", "dest_ip": "10.0.0.5",
         "src_ip": "10.9.9.9", "http": {"http_user_agent": "curl-exfil"}},
    ]
    src = _write(tmp_path, "eve.json", "\n".join(json.dumps(x) for x in lines) + "\n")
    rule = _rule("Exfil user agent", "6f1c6a52-0a43-4d0e-9a55-3a5b9f7f1d13",
                 "{http.http_user_agent|contains: exfil}", logsource="{product: suricata, service: http}")
    alerts = load(src)
    source, recs = sigma.read_records(src)
    hits = [d.alert for d in sigma.run(_rules(tmp_path, rule), source, recs, origin=src)]
    assert len(alerts) == 1 and len(hits) == 1
    [inc] = _score(alerts + hits)
    assert inc.risk_score > 59


def test_same_position_in_two_files_is_two_records(tmp_path):
    a = _write(tmp_path, "a.json", json.dumps([_LONE_HIGH]))
    b = _write(tmp_path, "b.json", json.dumps([dict(_LONE_HIGH, timestamp="2026-06-13T02:03:00",
                                                    signature="DNS tunnelling")]))
    [inc] = _score(load(a) + load(b))
    assert inc.risk_score > 59


def test_alerts_without_a_record_count_by_signature():
    base = dict(timestamp=datetime(2026, 6, 13, 2, 0), source_host="db-01",
                severity=Severity.HIGH, technique_id="T1041")
    [inc] = _score([Alert(signature="X", **base), Alert(signature="X", **base)])
    assert inc.risk_score == 59
    [inc] = _score([Alert(signature="X", **base), Alert(signature="Y", **base)])
    assert inc.risk_score > 59


def test_record_positions_line_up_for_eve(tmp_path):
    lines = [
        json.dumps({"timestamp": "2026-06-13T02:00:00", "event_type": "flow", "dest_ip": "10.0.0.5"}),
        "   ",
        json.dumps({"timestamp": "2026-06-13T02:00:01", "event_type": "alert", "dest_ip": "10.0.0.5",
                    "src_ip": "10.9.9.9", "alert": {"signature": "X", "severity": 2}}),
    ]
    p = _write(tmp_path, "eve.json", "\r\n".join(lines) + "\r\n")
    [alert] = load(p)
    _, recs = sigma.read_records(p)
    assert alert.record[1] == 1
    assert recs[alert.record[1]]["event_type"] == "alert"


def test_record_positions_line_up_for_csv(tmp_path):
    p = _write(tmp_path, "alerts.csv",
               'timestamp,host,signature,severity\n'
               '2026-06-13T02:00:00,db-01,"multi\nline",high\n'
               '\n'
               '2026-06-13T02:01:00,db-01,second,high\n')
    alerts = load(p)
    _, recs = sigma.read_records(p)
    assert [a.record[1] for a in alerts] == [0, 1]
    assert [recs[a.record[1]]["signature"] for a in alerts] == ["multi\nline", "second"]


def test_record_is_not_in_the_report():
    [a, *_] = load("samples/alerts.json")
    assert a.record[1] == 0
    assert "record" not in a.to_dict()


def test_json_array_with_a_non_object_is_rejected(tmp_path):
    p = _write(tmp_path, "bad.json", json.dumps([_LONE_HIGH, "oops"]))
    with pytest.raises(ValueError, match="index 1: not a JSON object"):
        load(p)
    with pytest.raises(ValueError, match="index 1: not a JSON object"):
        sigma.read_records(p)


def test_eve_line_that_is_not_an_object_is_rejected(tmp_path):
    p = _write(tmp_path, "eve.json", "null\n")
    with pytest.raises(ValueError, match="line 1: not a JSON object"):
        load(p, fmt="suricata")
    with pytest.raises(ValueError, match="line 1: not a JSON object"):
        sigma.read_records(p, fmt="suricata")
