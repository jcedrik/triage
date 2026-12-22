"""Each shipped Sigma rule against the changes an attacker can make cheaply,
in the order of the Pyramid of Pain. docs/PYRAMID.md states these results in
a table, and the last tests keep the two in step."""

import copy
import glob
import os
import re

import pytest

yaml = pytest.importorskip("yaml")

from triage import sigma  # noqa: E402

RULES = {os.path.basename(r.path): r for r in sigma.load_rules("rules").rules}

EXTERNAL, OTHER_EXTERNAL, INTERNAL = "203.0.113.9", "198.51.100.77", "10.0.0.5"
NAME = ("signature",)
EVE_NAME, EVE_CATEGORY = ("alert", "signature"), ("alert", "category")
SENSOR, RAW = "another sensor's alert", "raw HTTP log"


def eve(signature, category, src, dst, technique=""):
    return {"timestamp": "2026-06-13T02:00:00", "event_type": "alert", "src_ip": src, "dest_ip": dst,
            "alert": {"signature": signature, "category": category, "action": "allowed",
                      "metadata": {"mitre_technique_id": [technique]} if technique else {}}}


def other(signature, src, dst):
    return {"timestamp": "2026-06-13T02:00:00", "host": "web-01", "severity": "high",
            "signature": signature, "src_ip": src, "dst_ip": dst}


def put(record, *changes):
    out = copy.deepcopy(record)
    for path, value in changes:
        node = out
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return out


HTTP = {"timestamp": "2026-06-13T02:00:00", "event_type": "http", "src_ip": EXTERNAL, "dest_ip": INTERNAL,
        "http": {"hostname": "shop.example", "url": "/", "http_user_agent": "sqlmap/1.8.2#stable"}}
UA = ("http", "http_user_agent")
EXFIL = eve("ET EXFIL Large outbound transfer", "Exfiltration", INTERNAL, EXTERNAL)
WEB = eve("ET WEB_SERVER SQL Injection", "Web Application Attack", EXTERNAL, INTERNAL)
SHELL = eve("ET WEB_SERVER WebShell Generic", "Trojan Activity", EXTERNAL, INTERNAL, "T1505.003")
NO_ID = (("alert", "metadata"), {})

# What each rule is about, a record it matches, the field with the attacker's
# address, changes it survives, changes to what it reads that silence it, and
# ordinary records it must leave alone.
CASES = {
    "suricata_http_hacktool_user_agent.yml": dict(
        level="Network artifact", reads=RAW, record=HTTP, address="src_ip",
        survives=[[(UA, "sqlmap/9.9 (https://sqlmap.org)")], [(("http", "hostname"), "other.example")]],
        cell='an ordinary user agent',
        silenced=[[(UA, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")]],
        ordinary=[[(UA, "curl/8.5.0")]]),
    "triage_credential_dumping_tool_names.yml": dict(
        level="Tool", reads=SENSOR, record=other("Mimikatz detected", "", ""), address="src_ip",
        survives=[[(NAME, "LSASS memory read by unsigned process")], [(NAME, "Credential dump from a registry hive")]],
        cell='an alert name without `mimikatz`, `lsass` or `credential dump`',
        silenced=[[(NAME, "NTDS.dit copied from a shadow copy")]],
        ordinary=[[(NAME, "Successful logon")]]),
    "suricata_exfil_internal_to_external.yml": dict(
        level="TTP", reads=SENSOR, record=EXFIL, address="dest_ip",
        survives=[[(EVE_NAME, "ET EXFIL Archive posted to a paste site")]],
        cell='a signature outside `ET EXFIL`',
        silenced=[[(EVE_NAME, "ET POLICY Unusual upload volume")]],
        ordinary=[[(("dest_ip",), "10.0.0.77")]]),
    "suricata_web_attack_allowed_from_external.yml": dict(
        level="TTP", reads=SENSOR, record=WEB, address="src_ip",
        survives=[[(EVE_NAME, "ET WEB_SERVER Path Traversal")]],
        cell='another category than `Web Application Attack`',
        silenced=[[(EVE_CATEGORY, "Attempted Administrator Privilege Gain")]],
        ordinary=[[(("alert", "action"), "blocked")], [(("src_ip",), "10.0.0.8")]]),
    "suricata_webshell_activity.yml": dict(
        level="TTP", reads=SENSOR, record=SHELL, address="src_ip",
        survives=[[(EVE_NAME, "ET WEB_SERVER Suspicious POST to image folder")], [NO_ID]],
        cell='an alert with neither the word `webshell` nor the id `T1505.003`',
        silenced=[[(EVE_NAME, "ET WEB_SERVER Suspicious POST to image folder"), NO_ID]],
        ordinary=[[(EVE_NAME, "ET INFO Session Traversal"), NO_ID]]),
    "triage_brute_force_from_external_source.yml": dict(
        level="TTP", reads=SENSOR, record=other("SSH brute force attempt", EXTERNAL, INTERNAL), address="src_ip",
        survives=[[(NAME, "RDP brute force")]],
        cell='an alert name without `brute force`',
        silenced=[[(NAME, "Many failed logons")]],
        ordinary=[[(("src_ip",), "10.0.0.8")], [(NAME, "Successful logon")]]),
    "triage_c2_beacon_to_external_destination.yml": dict(
        level="TTP", reads=SENSOR, record=other("Periodic C2 beacon", INTERNAL, EXTERNAL), address="dst_ip",
        survives=[[(NAME, "DNS beaconing")], [(NAME, "C2 traffic to a rare host")]],
        cell='an alert name without `C2` or `beacon`',
        silenced=[[(NAME, "Regular outbound connections")]],
        ordinary=[[(("dst_ip",), "10.0.0.77")], [(NAME, "Software update")], [(NAME, "Upload to EC2 bucket")]]),
}

each_rule = pytest.mark.parametrize("name", sorted(CASES))


@each_rule
def test_matches_its_case_and_survives_a_new_external_address(name):
    case, rule = CASES[name], RULES[name]
    assert rule.matches(case["record"])
    assert rule.matches(put(case["record"], ((case["address"],), OTHER_EXTERNAL)))


@each_rule
def test_changes_it_survives(name):
    for change in CASES[name]["survives"]:
        assert RULES[name].matches(put(CASES[name]["record"], *change)), change


@each_rule
def test_changes_that_silence_it(name):
    assert CASES[name]["silenced"]
    for change in CASES[name]["silenced"]:
        assert not RULES[name].matches(put(CASES[name]["record"], *change)), change


@each_rule
def test_ordinary_records_do_not_match(name):
    # A rule that matched everything would survive any change.
    assert CASES[name]["ordinary"]
    for change in CASES[name]["ordinary"]:
        assert not RULES[name].matches(put(CASES[name]["record"], *change)), change


def doc_rows():
    with open("docs/PYRAMID.md", encoding="utf-8") as fh:
        return {m.group(1): [c.strip() for c in m.group(0).strip("|\n").split("|")]
                for m in re.finditer(r"^\| `([\w.]+\.yml)` \|.*$", fh.read(), re.M)}


def test_every_rule_has_a_case_and_a_row_that_agrees():
    files = {os.path.basename(p) for p in glob.glob("rules/**/*.yml", recursive=True)}
    rows = doc_rows()
    assert files == set(CASES) == set(RULES) == set(rows)
    for name, (_, *cells) in rows.items():
        # Level and source are judgments; `cell` puts the tested changes in words.
        case = CASES[name]
        assert cells == [case["level"], case["reads"], "yes", case["cell"]], name


# ---- no indicator from the bottom of the pyramid ----

OURS = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
INDICATOR_FIELD = re.compile(r"hostname|sni|rrname|domain|url|md5|sha\d*|hash|ja3|ja4|fingerprint|serial", re.I)
INDICATOR_VALUE = re.compile(
    r"\d+\.\d+\.\d+|[0-9a-f]{0,4}:[0-9a-f:]*:[0-9a-f]*|\b[0-9a-f]{32,64}\b"
    r"|\b[a-z0-9-]+\.(?:com|net|org|io|info|biz|xyz|top|ru|cn|example)\b", re.I)


def indicators(detection):
    """Fields or values of a detection that name an address, a domain or a hash."""
    found = []

    def walk(node, field=""):
        if isinstance(node, dict):
            for k, v in node.items():
                if INDICATOR_FIELD.search(str(k).split("|")[0]):
                    found.append(str(k))
                walk(v, str(k))
        elif isinstance(node, list):
            for v in node:
                walk(v, field)
        elif isinstance(node, str) and node not in OURS and INDICATOR_VALUE.search(node):
            found.append(f"{field}: {node}")

    walk({k: v for k, v in detection.items() if k != "condition"})
    return found


def test_no_rule_names_an_address_a_domain_or_a_hash():
    # One change of server or a recompile and such a rule is dead. The
    # internal ranges describe our side, not the attacker's.
    for path in glob.glob("rules/**/*.yml", recursive=True):
        with open(path, encoding="utf-8") as fh:
            assert indicators(yaml.safe_load(fh)["detection"]) == [], path


@pytest.mark.parametrize("planted", [
    {"tls.sni": "evil-c2.example"}, {"dns.rrname|endswith": "evil.com"}, {"signature|contains": "evil.com"},
    {"src_ip|startswith": "198.51.100."}, {"src_ip": "2001:db8::bad"}, {"src_ip|cidr": ["10.0.0.0/8", "198.51.100.0/24"]},
    {"fileinfo.sha256": "x"}, {"raw|contains": "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"},
])
def test_the_guard_sees_a_planted_indicator(planted):
    assert indicators({"sel": planted, "condition": "sel"})
