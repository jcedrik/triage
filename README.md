# triage

[![CI](https://github.com/jcedrik/triage/actions/workflows/ci.yml/badge.svg)](https://github.com/jcedrik/triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)
![Benchmark gate](https://img.shields.io/badge/benchmark-recall%20100%25%20%C2%B7%20FP%200%25-success.svg)

A SOC alert correlation engine. Takes a pile of IDS and endpoint alerts,
collapses them into a short list of incidents, scores each one 0 to 100, maps
it onto the MITRE ATT&CK kill chain, and hands you the one you should open
first. It also runs [Sigma](https://github.com/SigmaHQ/sigma) rules, the open
detection format SOC teams share, on the same input.

```
triage eve.json --sigma rules --pivot-src-ip --html dashboard.html --kql hunt.kql
```

```mermaid
flowchart LR
    S1[triage JSON] --> P[Parsers]
    S2[CSV export] --> P
    S3[Suricata eve.json] --> P
    W[Windows event logs] --> H[PowerShell hunts] --> S1
    S1 --> SG
    S2 --> SG
    S3 --> SG[Sigma engine<br/>rules/*.yml, every EVE record]
    SG --> C
    P --> C[Correlator<br/>host + time window]
    C --> C2[Pivot on external src_ip<br/>cross-host campaigns]
    C2 --> SC[Scorer<br/>worst alert + tactic span + volume<br/>single-stage cap]
    SC --> M[MITRE ATT&CK<br/>52 techniques, 13 tactics]
    M --> R1[terminal]
    M --> R2[JSON]
    M --> R3[HTML dashboard]
    M --> R4[KQL for Sentinel]
    SC --> X{{exit 1 if any Critical}}
```

![triage dashboard](docs/dashboard.png)

## Numbers

Measured on labelled datasets where every alert is tagged *attack* or
*benign* and the engine never sees the tag ([`bench/RESULTS.md`](bench/RESULTS.md)).

| Dataset | Alerts | Incidents | Reduction | Campaign recall | False-positive rate | Precision@10 |
|---|---:|---:|---:|---:|---:|---:|
| one week, 14 intrusions, 24 noise sources | 466 | 124 | 3.8x | 100 % | 0 % | 100 % |
| one month, 52 intrusions, 101 noise sources | 1,899 | 552 | 3.4x | 100 % | 0 % | 100 % |

*False-positive rate* is the share of benign-only incidents that get scored
High or Critical, which is the share an analyst would open for nothing.
Before the single-stage cap it was 10.9 %: every nightly backup job looked like
exfiltration. The benchmark runs in CI and fails the build if recall drops or
the false-positive rate climbs above 5 %.

With the shipped Sigma rules on top (`--sigma rules`, same datasets, pivot on):

| Dataset | Alerts with Sigma | Sigma matches | Matches on benign alerts | Campaign recall | False-positive rate | Precision@10 |
|---|---:|---:|---:|---:|---:|---:|
| one week | 481 | 15 | 0 | 100 % | 0 % | 100 % |
| one month | 1,946 | 47 | 0 | 100 % | 0 % | 100 % |

The brute force rule shows why Sigma filters matter: without its
`filter_main_internal_source` it matches 85 alerts on the week, 79 of them
benign (the misconfigured internal clients). With the filter: 6 matches, 0
benign. CI runs the same gate with the rules loaded.

The data is synthetic and the generator is small, so read these as a
regression gate, not as production detection rates. Next step is feeding
real Atomic Red Team runs through Suricata into the engine, which is why the
EVE parser exists.

## Install and run

```bash
pip install -e .                                 # core: no third-party dependency
pip install -e ".[sigma]"                        # adds PyYAML, only needed for --sigma
triage samples/alerts.json                       # 8 alerts -> 3 incidents, the real one at 100
triage samples/eve.json                          # Suricata, auto-detected
triage samples/eve.json --sigma rules            # + 4 Sigma detections, one on an http record
triage alerts.json --pivot-src-ip                # merge cross-host activity from one attacker
triage alerts.json --html dash.html --json out.json --kql hunt.kql
```

| Flag | Default | What it does |
|---|---|---|
| `--window MIN` | 30 | quiet gap after which a new incident starts on the same host |
| `--pivot-src-ip` | off | merge incidents on different hosts that share an external address (the source of an attack or the destination of an outbound alert) and overlap in time |
| `--format` | auto | `json`, `csv` or `suricata`; auto sniffs the file |
| `--json FILE` | | machine-readable report |
| `--html FILE` | | self-contained dashboard |
| `--kql FILE` | | one Microsoft Sentinel hunting query per incident |
| `--sigma PATH` | | run the Sigma rules in a file or directory; each match is an alert |
| `--sigma-min-level` | informational | only load rules at or above this Sigma level |
| `--quiet` | | no terminal summary |

Exit code `1` when any incident is Critical, so it gates a pipeline.

## Input formats

**Native JSON**, a list of objects. `timestamp`, `host`, `signature`,
`severity` are required; `technique_id`, `category`, `src_ip`, `dst_ip`,
`raw` are optional. Unknown fields are ignored, which is how the benchmark
datasets carry their labels in the same file.

**CSV** with the same fields as columns.

**Suricata `eve.json`**: newline-delimited, only `event_type: alert`
records become alerts (Sigma rules see every record, see below). Severity 1 to 4 maps to Critical to Low. The ATT&CK id is taken from
the rule metadata (`mitre_technique_id`, which ET Open rules carry) or, failing
that, from a `T1234` token in the signature. Sub-techniques roll up to the
parent. An alert is filed under the machine it is about: `dest_ip` when the
traffic comes in or stays inside, `src_ip` when an internal host talks to an
external one (exfiltration, a beacon), or the `host` field when there is one.
A transfer out then joins the web shell that caused it, when both fall in the
same time window.

## How it decides

**Correlation** is host plus time window: alerts on one host keep joining the
same incident until there is a quiet gap longer than the window. With
`--pivot-src-ip`, a second pass unions incidents on different hosts that
share an external address and overlap in time: one attacker hitting several
hosts, or several hosts calling one command server. RFC 1918, loopback and
link-local addresses are never pivoted on, otherwise a proxy or a jump host
would glue the whole estate into one incident.

Filing an outbound alert under the internal host has a cost, pinned by tests:

- A sensor behind a proxy or a NAT gateway sees one internal source for
  everybody, so the outbound alerts of unrelated users share one incident and
  can add up to a Critical. Put the sensor on the client side of the proxy, or
  give the records a `host` field.
- A background scan of a server and its nightly backup ten minutes later are
  now one incident with two tactics, a High, where they were two Mediums.
- Two hosts sending data to one address are two incidents unless
  `--pivot-src-ip` is on. They used to share one, filed under that address.
- With `--pivot-src-ip`, hosts that alert on one popular destination in the same
  window (a public resolver, a SaaS, a CDN) are joined too, on JSON and CSV
  input as well. A Critical on one of them then covers them all. Multicast and
  broadcast addresses are left out.

**Scoring** is explainable on purpose: base points from the worst alert
(Info 5, Low 15, Medium 35, High 60, Critical 80), +8 per additional ATT&CK
tactic, +2 per alert capped at 16. One rule learned from the benchmark: an
incident made of a single signature in a single tactic is capped at 59
(Medium) unless that alert is Critical. That is what separates a backup job
from an intrusion. For that cap, a Sigma match on a record that already raised
an alert of its own (an IDS alert and a Sigma rule on one eve.json line) does
not count as a second signature; details under Sigma rules below.

**MITRE mapping** covers 52 techniques across 13 of the 14 enterprise tactics
(all but Resource Development), listed in [`docs/MITRE.md`](docs/MITRE.md). Tactics are sorted in kill-chain
order so the report reads as a story: Initial Access, Execution, Credential
Access, Exfiltration.

## Sigma rules

`--sigma PATH` loads every `.yml` and `.yaml` file under PATH and runs it on the input, the way
[Chainsaw](https://github.com/WithSecureLabs/chainsaw) and
[Hayabusa](https://github.com/Yamato-Security/hayabusa) run Sigma on event
logs: rules are evaluated in place, nothing is converted to a SIEM query
first. On a Suricata file the rules see every EVE record (`http`, `dns`,
`flow`, ...), not only the `alert` ones, so a rule can catch what no IDS
signature fired on.

A match becomes an ordinary alert: the rule `title` is the signature, the
`level` is the severity (informational to critical map one to one), and the
first `attack.tXXXX` tag is the technique (sub-techniques roll up). It then
goes through the same correlation, scoring and ATT&CK mapping as every other
alert. The JSON report keeps the rule `id`, `level`, `tags` and file on the
alert, and the terminal marks it `(sigma)`.

Supported subset (Sigma specification 2.1.0):

| Part | Supported |
|---|---|
| Detection | maps (AND), lists of values and lists of maps (OR), keyword lists, the `'\|all'` keyword map, `''` and `null` |
| Values | `*` and `?` wildcards, backslash escapes, case-insensitive by default |
| Modifiers | `contains`, `startswith`, `endswith`, `all`, `re` (+ `i`, `m`, `s`), `cidr`, `exists`, `cased` |
| Condition | `and`, `or`, `not`, parentheses, `1 of x*`, `all of x*`, `1 of them`, `all of them`, a list of conditions |
| Logsource | `product: triage` (JSON and CSV alerts), `product: suricata`, optionally with `service: <event_type>` |

Fields are the input's own names; nested EVE fields use a dotted path
(`alert.signature`, `http.http_user_agent`). A list value matches when any of
its items does. A value with no wildcard that reads as a number also matches
the same number written differently (`1` and `1.0`). `re` is a case-sensitive
search, as in the specification, run on at most the first 64 KiB of a field.
Plain values, `contains`, `startswith` and `endswith` are matched without
regular expression backtracking, so a long field cannot stall a run.

Everything else is reported on stderr and the rule is skipped, never
half-evaluated: other modifiers (`base64`, `base64offset`, `windash`, `utf16*`,
`gt`/`lt`, `neq`, `fieldref`, `expand`, time modifiers), aggregations (`|` in
the condition, `timeframe`), correlation rules, multi-document collections,
other logsources, a missing `level`, and rules with status `deprecated` or
`unsupported` (Hayabusa does not load those by default either). A file that is
not UTF-8, not a regular file, larger than 1 MiB, uses YAML aliases or repeats
a key is skipped the same way.

Treat rule files as code: `re` patterns come from the rule, so only load rules
you have read. Rules are YAML 1.1, so quote values YAML would otherwise turn
into something else: `'yes'`, `'on'`, `'0x17'`, `'010'`, dates.

```
$ triage samples/eve.json --sigma rules --quiet
triage: sigma: 7 rules loaded, 0 skipped, 0 below --sigma-min-level; 4 apply to suricata input; 4 matches from 4 rules
```

Shipped rules, all written for this repo and MIT like the code
([`rules/`](rules/)):

| Rule | Logsource | Level | ATT&CK |
|---|---|---|---|
| Web Application Attack Allowed From An External Source | suricata / alert | high | T1190 |
| Web Shell Activity Detected By Suricata | suricata / alert | critical | T1505.003 |
| Exfiltration Alert On Traffic Leaving The Internal Network | suricata / alert | high | T1041 |
| Offensive Tool User Agent In Suricata HTTP Logs | suricata / http | high | T1190 |
| Brute Force From An External Source | triage | medium | T1110 |
| Credential Dumping Named By An Endpoint Sensor | triage | critical | T1003 |
| Command And Control Beacon To An External Destination | triage | high | T1071 |

How hard is each rule to get around? [`docs/PYRAMID.md`](docs/PYRAMID.md) puts
the seven on the Pyramid of Pain, with a test for what each one survives and
what silences it. All seven survive a new external address. Each goes silent
when the text it reads changes, and six depend on another sensor seeing the
attack first.

For the single-stage cap, a Sigma rule that matches a record which already
raised an alert of its own does not count as a second signature, however many
such rules match. A Sigma match on a record that raised nothing (a flow or
http line) does count, so more matches can never lower a score. Tactics and
volume still count every alert, so a Sigma rule that tags another tactic
still lifts the cap. On JSON or CSV input every record is already an alert,
so a `product: triage` rule can lift the cap only by adding a tactic. This is a
downgrade for a lone alert: on the eve sample it took a real exfiltration
step from 64 (High) to 59 (Medium) until outbound alerts were filed under the
internal host, which put that step in the Critical incident it belongs to (see
the runbook). No incident score in the benchmark changed, so the benchmark
does not measure this rule either way.

## Windows hunts

A network sensor does not see a password that worked, a decoded command or a
new service. Two PowerShell scripts in [`hunt/`](hunt/) look for those in the
Windows event logs and write the hits as triage alerts:

```powershell
.\hunt\Export-WindowsEvents.ps1 -Hours 24 -OutFile web-01.json    # on the host, or -EvtxPath for copied logs
.\hunt\Invoke-WindowsHunt.ps1 -Path web-01.json -OutFile alerts.json
triage alerts.json
```

If Windows refuses to run them, start them with `powershell -ExecutionPolicy Bypass -File`.

| Hunt | Events | What raises an alert | ATT&CK |
|---|---|---|---|
| Encoded commands | 4688, Sysmon 1 | an `-EncodedCommand` argument, decoded, whatever the program is called. Medium; High if the text holds a word from a list of ways to download or run more code, or if Java started it; Critical if a web server, SQL Server or an Office program did | T1059 |
| Password attacks | 4625, 4624 | failures from one address on one host within 10 minutes, on 8 accounts (spray) or 10 times on one (brute force): Medium. Then a logon from that address, within an hour on an account that failed, or within 10 minutes of a spray on any account: Critical, or High if the account had logged on from there before the first failure | T1110, T1078 |
| Persistence | 7045, 4698, 1102 | a new service or scheduled task that starts a script interpreter, a file on a network share or a file in an unusual folder, or a cleared Security log: High | T1543, T1053, T1070 |

An unusual folder is anything but Program Files, the folders under `C:\Windows`
(minus a short list users can write to, like `Temp`) and Defender's own.

The scripts only read the logs, and never run what they decode. The hunt runs
on any platform, so the export can be copied off the host. The decoded command
is in the `raw` field of the alert.

[`samples/windows.json`](samples/windows.json) holds 120 invented events
([the script that writes them](samples/make_windows_events.py)). The hunts keep
6, and triage makes 2 incidents of them:

```
[CRITICAL] INC-0001  host=web-01.corp.example  risk=100/100  alerts=5
   kill chain: Execution -> Persistence -> Defense Evasion -> Credential Access
[MEDIUM] INC-0002  host=ws-14.corp.example  risk=37/100  alerts=1
   kill chain: Execution
```

The Medium is an administrator's tool that encodes a harmless command. In CI
the hunts run on PowerShell 7 and on Windows PowerShell 5.1. The Windows jobs
also create a real encoded command, scheduled task and service, export the
runner's own logs, live and as `.evtx`, and check that all three are found.

What they miss:

- 4688 only holds the command line if the audit policy says so, and 4698 needs
  its own audit setting. The export reports a log it cannot read, but it cannot
  tell a quiet log from a policy that is off.
- An attack spread over many addresses or many hosts, slower than the window,
  or that stops short of both thresholds: 7 accounts with 9 tries each raise
  nothing. The thresholds are parameters. They were not tuned on real traffic.
- Failed logons that record no address, and failures that only a domain
  controller sees (4771, 4776).
- The word list for downloads is a list. An obfuscated command stays Medium.
- A file dropped where programs normally live, such as `System32`, and Windows
  tools used as launchers (`forfiles`).
- Tasks that start a COM handler instead of a program, and logs other than
  Security being cleared.

Where they are noisy:

- Many people behind one address (a gateway, a VPN) can look like a spray, and
  a service whose expired password gets fixed looks like a brute force that
  worked. Both can be Critical if the export does not reach back to a logon from
  before. Behind a gateway, everyone who logs on around the "spray" gets an alert.
- Software that updates itself from a user's profile, OneDrive for example,
  applications in a folder like `D:\Apps`, and administrators who use PsExec look
  like persistence. Alone, such an alert is
  capped at Medium by the scorer; next to another one, it is not.

The hosts have their Windows names here and their addresses in a Suricata file,
so triage does not join the two sources by itself.

## Into Sentinel

`--kql` writes one hunting query per incident against the `SecurityAlert`
table, scoped to the incident's hosts, source IPs, time span and techniques.
Open it in Microsoft Sentinel, run it, and you are looking at the same
incident in the SIEM. Adjust the table name for your connector.

## Benchmark

```bash
python bench/generate_dataset.py --days 7 --seed 42 --out bench/data/week.json
python bench/evaluate.py bench/data/week.json --pivot-src-ip
```

Add `--sigma rules` to `evaluate.py` to measure a rule set on the same
labels; a Sigma alert inherits the label of the record it matched.

`generate_dataset.py` draws from four attack chains and four benign noise
patterns (authorised scanner, flapping signature, misconfigured client,
backup job) with a seed. `evaluate.py` reports reduction, campaign recall,
false-positive rate, purity and precision@10. Change the scorer, re-run,
and you know what you broke.

## Layout

```
triage/
  models.py      Alert and Incident
  parsers.py     JSON, CSV, Suricata EVE
  net.py         internal ranges, which end of a record is the asset
  correlator.py  host+time grouping, external address pivot
  scorer.py      risk score and severity
  mitre.py       technique -> tactic
  report.py      terminal, JSON, HTML, KQL
  sigma.py       Sigma loader, condition parser, matcher
  cli.py
hunt/            PowerShell: export Windows events, hunt them, write triage alerts
rules/           Sigma rules: suricata/ for EVE, triage/ for JSON and CSV alerts
bench/           labelled datasets, generator, evaluator, RESULTS.md
docs/RUNBOOK.md  incident response with triage, NIST SP 800-61r3, one replayed incident
docs/PYRAMID.md  the Sigma rules on the Pyramid of Pain, what silences each one
tests/           201 tests: correlation, pivot, scoring cap, parsers, KQL, Sigma, Windows hunts
```

## Next

- Replay Atomic Red Team runs from the Purple Team lab through Suricata and
  Elastic, feed the real `eve.json` here, and publish those numbers.
- Correlate on technique chains, not only on host and source IP, to catch
  slow intrusions that stay under the time window.
- Streaming mode for a live `eve.json`.
- The labelled benchmark has no outbound alert, so it cannot measure host
  attribution. Add outbound chains and outbound noise (proxy, backups).
- Sigma correlation rules (`event_count`, `temporal`), which would express the
  multi-stage chains directly.

## License

MIT
