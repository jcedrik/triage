"""Which machine an EVE record is filed under, and what that does to the
incident: outbound alerts belong to the internal machine that sent them."""

import json

import pytest

from triage import sigma
from triage.correlator import Correlator
from triage.models import Severity
from triage.net import eve_host, side
from triage.parsers import load
from triage.scorer import score_all


@pytest.mark.parametrize("src, dst, host", [
    ("203.0.113.9", "10.0.0.5", "10.0.0.5"),        # inbound attack: the target
    ("10.0.0.5", "203.0.113.9", "10.0.0.5"),        # exfiltration, beacon, reply: the sender
    ("10.0.9.9", "10.0.0.21", "10.0.0.21"),         # lateral: the target
    ("203.0.113.9", "198.51.100.7", "198.51.100.7"),  # both external: the target
    ("fd00::5", "2001:db8::9", "fd00::5"),          # same rule over IPv6
    ("", "203.0.113.9", "203.0.113.9"),             # no source: nothing better than dest_ip
    ("10.0.0.5", "", "unknown"),
    ("web-01", "203.0.113.9", "203.0.113.9"),       # not an address: no guess
])
def test_eve_host(src, dst, host):
    assert eve_host({"src_ip": src, "dest_ip": dst}) == host


def test_a_host_field_wins():
    assert eve_host({"host": "web-01", "src_ip": "10.0.0.5", "dest_ip": "203.0.113.9"}) == "web-01"


def test_documentation_ranges_are_external():
    assert side("203.0.113.9") == "external" and side("172.31.0.1") == "internal"
    assert side("172.32.0.1") == "external" and side("nope") == ""
    assert side("::ffff:10.0.0.5") == "internal" and side("::ffff:203.0.113.9") == "external"


def _incidents(path, with_sigma):
    alerts = load(path)
    if with_sigma:
        source, recs = sigma.read_records(path)
        rules = sigma.load_rules("rules").rules
        alerts += [d.alert for d in sigma.run(rules, source, recs, origin=path)]
    out = Correlator(pivot_src_ip=True).correlate(alerts)
    score_all(out)
    return {i.host: i for i in out}


@pytest.mark.parametrize("with_sigma", [False, True])
def test_the_sample_intrusion_is_one_incident(with_sigma):
    by_host = _incidents("samples/eve.json", with_sigma)
    assert set(by_host) == {"10.0.0.5", "10.0.0.21"}
    intrusion = by_host["10.0.0.5"]
    assert intrusion.severity == Severity.CRITICAL
    assert {"Initial Access", "Persistence", "Discovery", "Exfiltration"} <= set(intrusion.tactics)


def _eve(tmp_path, *records):
    p = tmp_path / "eve.json"
    p.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    return str(p)


def _alert(ts, src, dst, signature, technique):
    return {"timestamp": ts, "event_type": "alert", "src_ip": src, "dest_ip": dst,
            "alert": {"signature": signature, "severity": 2,
                      "metadata": {"mitre_technique_id": [technique]}}}


def _score(tmp_path, *records, pivot=True):
    alerts = load(_eve(tmp_path, *records))
    out = Correlator(pivot_src_ip=pivot).correlate(alerts)
    score_all(out)
    return sorted(((i.host, i.risk_score, i.severity) for i in out))


BEACON = _alert("2026-06-13T02:00:00", "10.0.0.5", "203.0.113.9", "ET MALWARE Beacon", "T1071")
UPLOAD = _alert("2026-06-13T02:03:00", "10.0.0.6", "203.0.113.9", "ET EXFIL Upload", "T1041")


def test_the_pivot_joins_two_hosts_calling_one_server(tmp_path):
    [(host, score, severity)] = _score(tmp_path, BEACON, UPLOAD)
    assert (host, severity) == ("10.0.0.5,10.0.0.6", Severity.HIGH)


def test_without_the_pivot_they_are_two_mediums(tmp_path):
    assert [(h, sev) for h, _, sev in _score(tmp_path, BEACON, UPLOAD, pivot=False)] == [
        ("10.0.0.5", Severity.MEDIUM), ("10.0.0.6", Severity.MEDIUM)]


def test_the_pivot_joins_a_victim_that_calls_back_and_a_host_under_attack(tmp_path):
    attack = _alert("2026-06-13T02:04:00", "203.0.113.9", "10.0.0.7", "ET SCAN Nmap", "T1046")
    [(host, _, _)] = _score(tmp_path, BEACON, attack)
    assert host == "10.0.0.5,10.0.0.7"


def test_the_pivot_ignores_internal_and_unreadable_addresses(tmp_path):
    a = _alert("2026-06-13T02:00:00", "10.0.0.2", "10.0.0.5", "A", "T1046")
    b = _alert("2026-06-13T02:01:00", "10.0.0.2", "10.0.0.6", "B", "T1046")
    c = _alert("2026-06-13T02:02:00", "nope", "10.0.0.7", "C", "T1046")
    d = _alert("2026-06-13T02:03:00", "nope", "10.0.0.8", "D", "T1046")
    assert len(_score(tmp_path, a, b, c, d)) == 4


@pytest.mark.parametrize("dst", ["239.255.255.250", "255.255.255.255", "ff02::fb", "0.0.0.0"])
def test_the_pivot_ignores_multicast_and_broadcast(tmp_path, dst):
    a = _alert("2026-06-13T02:00:00", "10.0.0.5", dst, "ET INFO Discovery", "T1046")
    b = _alert("2026-06-13T02:01:00", "10.0.0.6", dst, "ET INFO Discovery", "T1046")
    assert [h for h, _, _ in _score(tmp_path, a, b)] == ["10.0.0.5", "10.0.0.6"]


def test_cost_a_shared_public_destination_joins_hosts(tmp_path):
    a = _alert("2026-06-13T02:00:00", "10.0.0.5", "8.8.8.8", "ET DNS Query", "T1071")
    b = _alert("2026-06-13T02:01:00", "10.0.0.6", "8.8.8.8", "ET DNS Query", "T1071")
    assert [h for h, _, _ in _score(tmp_path, a, b)] == ["10.0.0.5,10.0.0.6"]


def test_cost_the_same_join_on_json_input(tmp_path):
    p = tmp_path / "alerts.json"
    row = {"severity": "medium", "signature": "DNS query", "technique_id": "T1071", "dst_ip": "8.8.8.8"}
    p.write_text(json.dumps([
        {**row, "timestamp": "2026-06-13T02:00:00", "host": "web-01", "src_ip": "10.0.0.5"},
        {**row, "timestamp": "2026-06-13T02:01:00", "host": "web-02", "src_ip": "10.0.0.6"}]))
    assert [i.host for i in Correlator(pivot_src_ip=True).correlate(load(str(p)))] == ["web-01,web-02"]


def test_cost_users_behind_a_proxy_share_one_incident(tmp_path):
    out = _score(tmp_path,
                 _alert("2026-06-13T02:00:00", "10.0.0.2", "203.0.113.9", "ET MALWARE Beacon", "T1071"),
                 _alert("2026-06-13T02:10:00", "10.0.0.2", "198.51.100.7", "ET POLICY Upload", "T1041"),
                 _alert("2026-06-13T02:20:00", "10.0.0.2", "192.0.2.44", "ET SCAN Outbound", "T1046"))
    assert [(h, sev) for h, _, sev in out] == [("10.0.0.2", Severity.CRITICAL)]


def test_cost_a_background_scan_and_a_backup_become_one_high(tmp_path):
    out = _score(tmp_path,
                 _alert("2026-06-13T02:00:00", "203.0.113.9", "10.0.0.5", "ET SCAN Nmap", "T1046"),
                 _alert("2026-06-13T02:10:00", "10.0.0.5", "198.51.100.7", "ET EXFIL Upload", "T1041"))
    assert [(h, sev) for h, _, sev in out] == [("10.0.0.5", Severity.HIGH)]


def test_a_lone_outbound_transfer_is_still_capped(tmp_path):
    # The nightly backup to a provider: right host now, same Medium as before.
    p = _eve(tmp_path, _alert("2026-06-13T02:00:00", "10.0.0.5", "203.0.113.9",
                              "ET EXFIL Large outbound transfer", "T1041"))
    [inc] = _incidents(p, True).values()
    assert (inc.host, inc.severity) == ("10.0.0.5", Severity.MEDIUM)
