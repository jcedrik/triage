# The shipped rules on the Pyramid of Pain

David Bianco's [Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
ranks indicators by how much it costs the attacker when you detect them: a
hash or an address changes in seconds, a tool takes time to replace, a
technique means working differently. The question for a rule is: what is the
cheapest change that silences it?

Every answer below is a test (`tests/test_pyramid.py`), not an opinion. The
test takes a record the rule matches, changes one thing, and checks whether
the rule still fires.

| Rule | Level | What it reads | Survives a new attacker address | Survives the same attack under another name |
|---|---|---|---|---|
| `suricata_http_hacktool_user_agent.yml` | Network artifact | raw HTTP log | yes | no |
| `triage_credential_dumping_tool_names.yml` | Tool | another sensor's alert | yes | yes |
| `suricata_exfil_internal_to_external.yml` | TTP | another sensor's alert | yes | no |
| `suricata_web_attack_allowed_from_external.yml` | TTP | another sensor's alert | yes | yes |
| `suricata_webshell_activity.yml` | TTP | another sensor's alert | yes | yes |
| `triage_brute_force_from_external_source.yml` | TTP | another sensor's alert | yes | no |
| `triage_c2_beacon_to_external_destination.yml` | TTP | another sensor's alert | yes | no |

"Another name" is one alternative wording or signature per rule, listed in the
test. A "yes" means that one did not silence the rule, not that none can.

## What this says

- **No rule sits on the bottom three levels.** None names an address, a domain
  or a hash; a test enforces it. The internal ranges in some rules describe our
  network, not the attacker's.
- **The one rule that reads raw traffic is the easiest to silence.** The user
  agent rule catches sqlmap run with its defaults, whatever the version, and
  stops when the header changes. It is worth having because it is cheap and it
  fired on a record that raised no IDS alert in the sample. It is not proof
  that no tool was used.
- **Five rules are at the top on paper, and they borrow it.** They describe a
  technique, but they read the verdict of Suricata or of an endpoint sensor. If
  that sensor does not see the attack, the rule has nothing to match. They add
  direction, outcome and priority; they do not add eyes.
- **Three of those five depend on wording** (exfiltration, brute force, C2). A
  sensor that names the same thing differently goes unnoticed. The web attack
  and web shell rules do better because they match a category or an ATT&CK id.

## What to do next with it

1. Prefer a category or a technique id over a signature name when a sensor
   gives one. That is what separates the two "yes" rules from the three "no".
2. The next rule worth writing reads raw records and describes behaviour, such
   as a server that starts more outbound connections than it ever does. That
   needs a count over time, which Sigma calls a correlation rule and this
   engine does not support yet (see Next in the README).
