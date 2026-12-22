"""Each shipped Sigma rule against the changes an attacker can make cheaply,
in the order of the Pyramid of Pain. docs/PYRAMID.md states these results in
a table; the last test keeps the two in step."""

import copy
import glob
import os
import re

import pytest

from triage import sigma

RULES = {os.path.basename(r.path): r for r in sigma.load_rules("rules").rules}

EXTERNAL, OTHER_EXTERNAL, INTERNAL = "203.0.113.9", "198.51.100.77", "10.0.0.5"


def eve(signature, category, src, dst, technique=""):
    return {"timestamp": "2026-06-13T02:00:00", "event_type": "alert", "src_ip": src, "dest_ip": dst,
            "alert": {"signature": signature, "category": category, "action": "allowed",
                      "metadata": {"mitre_technique_id": [technique]} if technique else {}}}


def other(signature, src, dst):
    return {"timestamp": "2026-06-13T02:00:00", "host": "web-01", "severity": "high",
            "signature": signature, "src_ip": src, "dst_ip": dst}


# rule file -> (a record it matches, field holding the attacker's address,
#               path of the text it reads, same attack described another way,
#               does the rule still match that other description?)
CASES = {
    "suricata_http_hacktool_user_agent.yml": (
        {"timestamp": "2026-06-13T02:00:00", "event_type": "http", "src_ip": EXTERNAL, "dest_ip": INTERNAL,
         "http": {"hostname": "shop.example", "url": "/", "http_user_agent": "sqlmap/1.8.2#stable"}},
        "src_ip", ("http", "http_user_agent"), "Mozilla/5.0", False),
    "suricata_exfil_internal_to_external.yml": (
        eve("ET EXFIL Large outbound transfer", "Exfiltration", INTERNAL, EXTERNAL),
        "dest_ip", ("alert", "signature"), "ET POLICY Unusual upload volume", False),
    "suricata_web_attack_allowed_from_external.yml": (
        eve("ET WEB_SERVER SQL Injection", "Web Application Attack", EXTERNAL, INTERNAL),
        "src_ip", ("alert", "signature"), "ET WEB_SERVER Path Traversal", True),
    "suricata_webshell_activity.yml": (
        eve("ET WEB_SERVER WebShell Generic", "Trojan Activity", EXTERNAL, INTERNAL, "T1505.003"),
        "src_ip", ("alert", "signature"), "ET WEB_SERVER Suspicious POST to image folder", True),
    "triage_brute_force_from_external_source.yml": (
        other("SSH brute force attempt", EXTERNAL, INTERNAL),
        "src_ip", ("signature",), "Many failed logons", False),
    "triage_c2_beacon_to_external_destination.yml": (
        other("Periodic C2 beacon", INTERNAL, EXTERNAL),
        "dst_ip", ("signature",), "Regular outbound connections", False),
    "triage_credential_dumping_tool_names.yml": (
        other("Mimikatz detected", "", ""),
        "src_ip", ("signature",), "LSASS memory read by unsigned process", True),
}


def put(record, path, value):
    out = copy.deepcopy(record)
    node = out
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return out


def matches(name, record):
    return RULES[name].matches(record)


@pytest.mark.parametrize("name", sorted(CASES))
def test_rule_matches_its_case_and_survives_a_new_address(name):
    record, address, _, _, _ = CASES[name]
    assert matches(name, record)
    assert matches(name, put(record, (address,), OTHER_EXTERNAL))


def test_the_user_agent_rule_survives_a_new_domain_and_tool_version():
    name = "suricata_http_hacktool_user_agent.yml"
    record = CASES[name][0]
    assert matches(name, put(record, ("http", "hostname"), "other.example"))
    assert matches(name, put(record, ("http", "http_user_agent"), "sqlmap/9.9 (https://sqlmap.org)"))


@pytest.mark.parametrize("name", sorted(CASES))
def test_same_attack_described_another_way(name):
    record, _, path, text, still = CASES[name]
    assert matches(name, put(record, path, text)) is still


def test_every_rule_has_a_case_and_a_row_that_agrees():
    files = {os.path.basename(p) for p in glob.glob("rules/**/*.yml", recursive=True)}
    assert files == set(CASES) == set(RULES)
    with open("docs/PYRAMID.md", encoding="utf-8") as fh:
        rows = {m.group(1): [c.strip() for c in m.group(0).strip("|\n").split("|")]
                for m in re.finditer(r"^\| `([\w.]+\.yml)` \|.*$", fh.read(), re.M)}
    assert set(rows) == files
    for name, cells in rows.items():
        assert cells[-2] == "yes", name                                    # new address
        assert cells[-1] == ("yes" if CASES[name][4] else "no"), name      # other description
        assert cells[1] in ("Network artifact", "Tool", "TTP"), name


def test_no_rule_names_an_address_a_domain_or_a_hash():
    # The bottom three levels: one change of server or a recompile and the
    # rule is dead. Internal ranges describe our side, not the attacker's.
    ours = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
    for path in glob.glob("rules/**/*.yml", recursive=True):
        with open(path, encoding="utf-8") as fh:
            detection = fh.read().split("\ndetection:", 1)[1].split("\ncondition:")[0]
        assert set(re.findall(r"\d+\.\d+\.\d+\.\d+(?:/\d+)?", detection)) <= ours, path
        assert not re.search(r"\b[0-9a-f]{32,64}\b|hostname|sha256|md5", detection), path
