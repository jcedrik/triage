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


def test_two_hosts_sending_to_one_address_are_not_filed_under_it(tmp_path):
    p = _eve(tmp_path,
             _alert("2026-06-13T02:00:00", "10.0.0.5", "203.0.113.9", "ET MALWARE Beacon", "T1071"),
             _alert("2026-06-13T02:01:00", "10.0.0.6", "203.0.113.9", "ET MALWARE Beacon", "T1071"))
    assert set(_incidents(p, False)) == {"10.0.0.5", "10.0.0.6"}


def test_a_lone_outbound_transfer_is_still_capped(tmp_path):
    # The nightly backup to a provider: right host now, same Medium as before.
    p = _eve(tmp_path, _alert("2026-06-13T02:00:00", "10.0.0.5", "203.0.113.9",
                              "ET EXFIL Large outbound transfer", "T1041"))
    [inc] = _incidents(p, True).values()
    assert (inc.host, inc.severity) == ("10.0.0.5", Severity.MEDIUM)
