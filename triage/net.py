"""Which addresses are ours, and which end of a network event is the asset."""

from __future__ import annotations

import ipaddress

# RFC 1918, loopback, link-local and unique local. Deliberately not
# ipaddress.is_private, which also flags documentation ranges such as
# 203.0.113.0/24 that show up in lab data and samples. Everything else counts as
# external, your own public addresses and 100.64.0.0/10 included: if your estate
# uses them, add them here and in the shipped Sigma rules.
INTERNAL = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
              "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")
]


def side(ip: str) -> str:
    """"internal", "external", or "" when the value is not an address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    addr = getattr(addr, "ipv4_mapped", None) or addr  # ::ffff:10.0.0.5
    return "internal" if any(addr in n for n in INTERNAL) else "external"


def external_peer(src: str, dst: str) -> str:
    """The outside address of an event, whichever way it goes, or ""."""
    if side(src) == "external":
        return src
    return dst if side(src) == "internal" and side(dst) == "external" else ""


def eve_host(ev: dict) -> str:
    """The asset an EVE record is about.

    A `host` field wins. Otherwise it is dest_ip, the machine being attacked,
    except when an internal source talks to an external destination
    (exfiltration, a beacon, a server's reply to an attacker): the asset is
    then the source, and dest_ip is the other party. Used for IDS alerts and
    for Sigma alerts, so both land on the same host.
    """
    if ev.get("host"):
        return str(ev["host"])
    src, dst = str(ev.get("src_ip") or ""), str(ev.get("dest_ip") or "")
    if side(src) == "internal" and external_peer(src, dst):
        return src
    return dst or "unknown"
