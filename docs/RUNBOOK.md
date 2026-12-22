# Incident response runbook with triage

How an analyst uses triage's output inside an incident response process
built on **NIST SP 800-61 Rev. 3**, *Incident Response Recommendations and
Considerations for Cybersecurity Risk Management: A CSF 2.0 Community
Profile* (A. Nelson, S. Rekhi, M. Souppaya, K. Scarfone, April 2025,
[doi:10.6028/NIST.SP.800-61r3](https://doi.org/10.6028/NIST.SP.800-61r3)).
It supersedes Rev. 2 (August 2012). The second half replays the incident in
[`samples/eve.json`](../samples/eve.json) end to end and closes with a short
blameless postmortem.

triage is one tool in this process, not the process. It covers the analysis
and prioritisation steps well, it gives evidence and scope for the response
steps, and it has nothing to say about recovery beyond "run it again on the
restored host". This runbook says which is which.

## How Rev. 3 is organised

Rev. 2 described a four-phase cycle: Preparation; Detection and Analysis;
Containment, Eradication and Recovery; Post-Incident Activity. Rev. 3 drops
it for the six Functions of the NIST Cybersecurity Framework 2.0, because
incidents are now frequent and more damaging, and recovering from them often
takes weeks or months, so lessons have to flow back continuously rather than
once at the end.

- **Govern, Identify, Protect** are the preparation layer. NIST is explicit
  that they are not part of incident response itself, but response fails
  without them.
- **Detect, Respond, Recover** are the incident response activities.
- **Identify > Improvement (ID.IM)** sits between the two: lessons from every
  Function feed into it and come back out as changes to all of them.

Rev. 2 phases map onto the Functions like this (Table 1 of the publication):

| Rev. 2 phase | CSF 2.0 Functions in Rev. 3 |
|---|---|
| Preparation | Govern, Identify (all categories), Protect |
| Detection and Analysis | Detect, Identify (Improvement) |
| Containment, Eradication and Recovery | Respond, Recover, Identify (Improvement) |
| Post-Incident Activity | Identify (Improvement) |

Subcategory ids below (GV.RR-02, DE.AE-03, ...) are the CSF 2.0 ones the
publication lists in its Tables 2 and 3. The wording here is a paraphrase;
read the publication for the exact text.

## Before an incident: Govern, Identify, Protect

| Function | Subcategory | What it means for a triage deployment |
|---|---|---|
| Govern | GV.RR-02 roles and authorities | Name who reads the triage output on shift and who may isolate a host. A Critical with nobody allowed to act on it is a report, not a response. |
| Govern | GV.PO-01 policy | Write down what each triage severity triggers. Suggested default: Critical pages on-call now, High is opened the same shift, Medium is reviewed daily, Low and Info feed hunting only. `triage` exits `1` on any Critical so a pipeline can page on it. |
| Govern | GV.OC-03 legal and contractual requirements | Know the notification clocks (regulator, customers, insurer) before you need them. They usually start when the organisation becomes aware of the incident or declares it (DE.AE-08), not at the first malicious event; record that moment in the ticket. triage's `first_seen` gives the other number reports ask for: how long the attacker was there before anyone knew. |
| Identify | ID.AM-01, ID.AM-02 inventories | triage keys incidents on the host it is given. Keep an inventory that maps addresses to owners and roles, or an incident on `10.0.0.5` tells nobody whose server it is. |
| Identify | ID.AM-03 network data flows | The internal ranges in the shipped Sigma rules (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and in `triage/net.py` (which end of a record is the asset, what the pivot ignores) are an encoding of this. If your estate uses other ranges, change both. |
| Identify | ID.RA-03 threats | Keep a Sigma rule directory per threat you care about, tagged with ATT&CK. `--sigma rules` turns those tags into tactics on the incident. |
| Protect | PR.PS-04 log records available for monitoring | Suricata must write `eve.json` with the `alert` type and the protocol types you want Sigma to see (`http`, `dns`, `tls`, `flow`). triage cannot correlate a record that was never logged. Keep the files long enough to replay a month. |
| Protect | PR.DS-11 backups | Recovery below assumes backups that are tested and protected. triage does not check this. |

## During an incident: Detect, Respond, Recover

| Function | Subcategory | Analyst step | triage output or command |
|---|---|---|---|
| Detect | DE.CM-01 network monitoring | Suricata watches the segment and writes EVE | `eve.json` |
| Detect | DE.AE-02 analyse adverse events | Run the IDS signatures and the Sigma rules over the same records | `triage eve.json --sigma rules` |
| Detect | DE.AE-03 correlate several sources | Group alerts per host and time window, merge across hosts on a shared external address | correlator, `--pivot-src-ip` |
| Detect | DE.AE-04 estimate impact and scope | Read the score, the number of hosts and the span of the kill chain | `risk_score`, `hosts`, `tactics` in `--json` |
| Detect | DE.AE-06 get the information to people and tools | Hand the result to the SIEM and to the on-call | `--json`, `--html`, `--kql`, exit code `1` |
| Detect | DE.AE-08 declare an incident when the criteria are met | Apply the GV.PO-01 mapping to the severity | Critical or High incident |
| Respond | RS.MA-02 triage and validate | Open the top incident first, confirm it in the SIEM | the KQL query for that incident |
| Respond | RS.MA-03 categorise and prioritise | Rank by score, not by arrival. NIST, under RS.MA: "incidents should not be handled on a first-come, first-served basis" | incidents are already sorted by `risk_score` |
| Respond | RS.MA-04 escalate | Escalate per policy, track every open incident | `incident_id` as the ticket key |
| Respond | RS.AN-03 what happened, root cause | Build the timeline from the alerts in order | `alerts[]` with timestamps, signatures, Sigma rule ids |
| Respond | RS.AN-06, RS.AN-07 records and evidence integrity | Keep the input and the report untouched, hash them, log what you ran | `sha256sum eve.json report.json` |
| Respond | RS.AN-08 magnitude | Look for the same attacker and indicators elsewhere | `src_ips`, `--pivot-src-ip`, the KQL widened to all hosts |
| Respond | RS.MI-01 contain | Isolate hosts, block external sources | `hosts`, `src_ips` (it also lists an internal host that sent data out) |
| Respond | RS.MI-02 eradicate | Remove persistence, disable breached accounts, fix the exploited weakness | `techniques` say where to look (T1505 web shell, T1003 credentials) |
| Respond | RS.CO-02, RS.CO-03 notify and share | Notify per GV.OC-03, update leadership | `--html` dashboard as the attachment |
| Recover | RC.RP-01 to RC.RP-05 | Restore from a verified backup, check integrity, watch the restored system | re-run triage with the same rules on new EVE data |
| Recover | RC.RP-06 declare the end, after-action report | Close when the criteria are met and the report is written | the postmortem below |
| Recover | RC.CO-03 communicate recovery | Tell stakeholders where recovery stands | |
| Identify | ID.IM-03 lessons from operations | Turn findings into rule, scorer or process changes, then measure them | `bench/evaluate.py --sigma rules` |

## Replay: samples/eve.json

The sample is synthetic: an Nmap scan, a sqlmap request, a SQL injection, a
web shell and an outbound transfer from one web server, plus one unrelated
internal scan later that morning. Addresses are documentation ranges. The
outputs below are copied from a real run of this repository.

### Detect

```
$ pip install -e ".[sigma]"
$ triage samples/eve.json --sigma rules --pivot-src-ip --json report.json --kql hunt.kql
triage: sigma: 7 rules loaded, 0 skipped, 0 below --sigma-min-level; 4 apply to suricata input; 4 matches from 4 rules
triage - 9 alerts correlated into 2 incident(s)

[CRITICAL] INC-0002  host=10.0.0.5  risk=100/100  alerts=8
   kill chain: Initial Access -> Persistence -> Discovery -> Exfiltration
   window: 2026-06-13 02:14 to 02:25
     - Critical ET WEB_SERVER Possible SQL Injection Attempt UNION SELECT [T1190]
     - Critical ET WEB_SERVER WebShell Generic - wget http - POST [T1505]
     - Critical Web Shell Activity Detected By Suricata [T1505] (sigma)
     ... and 5 more

[MEDIUM] INC-0001  host=10.0.0.21  risk=37/100  alerts=1
   kill chain: Discovery
   window: 2026-06-13 09:02 to 09:02
     - Medium   ET SCAN NMAP -sS window 1024 [T1046]

triage: JSON report written to report.json
triage: KQL queries written to hunt.kql
```

Exit code `1`: there is a Critical. Under the GV.PO-01 mapping above, on-call
is paged for INC-0002 (DE.AE-08), which already holds the whole intrusion, the
transfer out included. INC-0001 is Medium and waits for the daily review.

### Respond: triage and validate (RS.MA-02, RS.MA-03)

INC-0002 is first because it is first in the ranking, not because it arrived
first. The analyst runs the INC-0002 query from `hunt.kql` in Sentinel to see
the same alerts from the SIEM side. Its timeline, from `report.json`:

| Time (UTC) | Source | Detection | ATT&CK |
|---|---|---|---|
| 02:14:03 | Suricata alert | ET SCAN NMAP -sS window 1024 | T1046 |
| 02:15:09 | Sigma on an `http` record | Offensive Tool User Agent In Suricata HTTP Logs (sqlmap) | T1190 |
| 02:15:11 | Suricata alert | ET WEB_SERVER Possible SQL Injection Attempt UNION SELECT | T1190 |
| 02:15:11 | Sigma on that alert | Web Application Attack Allowed From An External Source | T1190 |
| 02:16:40 | Suricata alert | ET WEB_SERVER WebShell Generic - wget http - POST | T1505 |
| 02:16:40 | Sigma on that alert | Web Shell Activity Detected By Suricata | T1505 |
| 02:25:05 | Suricata alert | ET EXFIL Large outbound transfer to rare host | T1041 |
| 02:25:05 | Sigma on that alert | Exfiltration Alert On Traffic Leaving The Internal Network | T1041 |

The first six rows go from `203.0.113.9` to `10.0.0.5`, the last two the other
way. The action on every IDS alert is `allowed`: nothing was blocked inline.

### Respond: scope (RS.AN-08)

One incident, four tactics: scan, injection, web shell, then a large transfer
out 8 minutes 25 seconds after the shell, 11 minutes 2 seconds after the first
scan. `src_ips` lists both ends, `203.0.113.9` and `10.0.0.5` itself, because
the web server is the source of the transfer: block the external address,
isolate the internal one.

`--pivot-src-ip` found no other host that `203.0.113.9` attacked or that sent
data to it in this file. The next check is the rest of the estate, over a wider
window. The INC-0002 query is about one host and filters on the source
address and on the techniques already seen, so remove those three filters
(`CompromisedEntity`, `SrcIp` and `Techniques`) and look for the address in
either direction:

```
| where ExtendedProperties has "203.0.113.9"
```

INC-0001 (`10.0.9.9` scanning `10.0.0.21` at 09:02) shares no address and no
time with the intrusion. The step is to look `10.0.9.9` up in the inventory
(ID.AM-01); if it is the authorised scanner, close it and add a
`filter_optional_` search for it to whatever rule would otherwise fire.

### Respond: evidence, containment, eradication (RS.AN-07, RS.MI-01, RS.MI-02)

1. Preserve first: copy `eve.json`, `report.json` and `hunt.kql` to the case
   folder, record `sha256sum` of each, and note the exact command line used.
2. Contain: isolate `10.0.0.5` from the network, block `203.0.113.9` at the
   perimeter. Keep the host powered on if memory capture is planned.
3. Eradicate: remove the web shell (T1505) and anything it dropped, fix the
   injectable parameter (`/products.php?id`, from the http record), and treat
   every credential the web server could read as exposed (rotate database
   and service accounts). The T1041 transfer means data left; size it from
   the flow records before RS.CO-02 notifications.

### Recover (RC.RP-03 to RC.RP-06)

Restore `10.0.0.5` from a backup taken before 02:14 on 2026-06-13, after
checking that backup for the web shell (RC.RP-03). Bring it back with the
parameter fixed, then run the same command on the next day of EVE data from
that segment. Recovery ends when that run shows no incident on `10.0.0.5`
from the Sigma and IDS rules that fired here, and the after-action report
below is written (RC.RP-06).

## Postmortem of the first replay (blameless)

This is about the first time the sample was replayed, before action items 1
and 2 were done. That run produced three incidents, with the transfer alone in
an INC-0003. The outputs above are from the current version.

**Summary.** An external host scanned a web server reachable from the
internet, ran sqlmap against a SQL injection, installed a web shell and sent a large transfer to
itself, all within 11 minutes and 2 seconds. triage ranked the intrusion first
with a score of 100 and paged on it. The exfiltration step came out as a
separate incident filed under the attacker's address.

**What went well**

- The Critical was at the top of the list and the exit code paged without a
  human reading anything first.
- A Sigma rule on Suricata's `http` log caught sqlmap at 02:15:09, two seconds
  before the IDS signature, on a record that raised no IDS alert at all.
- Every Sigma alert carried its rule id and ATT&CK tag, so the timeline above
  was read straight off `report.json`.

**What did not**

- The exfiltration was filed under `203.0.113.9`. The EVE parser used
  `dest_ip` as the host, which is right for inbound attacks and wrong for
  outbound ones. `--pivot-src-ip` could not repair it because it pivots on the
  source address and never on internal ones, and here the source is the
  internal web server. The Sentinel query for INC-0003 had the same problem:
  it looked for `203.0.113.9` as the compromised entity.
- INC-0003 scored 64 (High) only because the Sigma exfiltration rule matched
  the same record as the Suricata signature, and two signatures on one record
  lifted the single-stage cap. That was right for a reason that is not about
  the attack. Fixing it alone (item 2) dropped this real exfiltration step to
  59 (Medium), reviewed daily instead of the same shift. Item 1 is what gives
  it the right priority: filed under `10.0.0.5`, it is one more stage of a
  Critical incident.
- Nothing was blocked: every alert action is `allowed`. That is a Protect
  finding (the sensor is passive), not a triage one.

**Contributing factors.** Host attribution was designed for inbound IDS
alerts, which is what the original samples contained. Sigma alerts were added
as independent alerts, and the scorer counted signatures, not records.

**Action items (ID.IM-03)**

| # | Action | Measured by |
|---|---|---|
| 1 | Done: an outbound EVE alert (internal source, external destination) is filed under the internal host, for Suricata and Sigma alerts alike | this replay goes from 3 incidents to 2; the intrusion is one Critical with 4 tactics instead of a Critical with 3 and a Medium. `bench/` cannot see it: its data has no outbound alert. `tests/test_host.py` pins what it gains and what it costs |
| 2 | Done: a Sigma alert on an already alerted record no longer counts as a second signature for the single-stage cap | INC-0003 in this replay goes from 64 (High) to 59 (Medium). `bench/evaluate.py --sigma rules` cannot see the change: no incident score moves on week or month |
| 3 | Check `10.0.9.9` against the scanner inventory and add a `filter_optional_` search if it is authorised | INC-0001 no longer appears |

Items 1 and 2 change the scorer or the parser, so each gets its own change
with the benchmark numbers before and after. Both are done; item 3 needs an
inventory, which this sample does not have.
