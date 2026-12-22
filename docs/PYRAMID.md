# The shipped rules on the Pyramid of Pain

David Bianco's [Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
ranks indicators by how much it costs the attacker when you detect them: a
hash or an address changes in seconds, a tool takes time to replace, a
technique means working differently. The question for a rule is: what is the
cheapest change that silences it?

The last two columns come from tests (`tests/test_pyramid.py`): take a record
the rule matches, change what the cell names, check whether it still fires. The
level and the source are my reading of the rule.

| Rule | Level | What it reads | Survives a new external address | Silenced by |
|---|---|---|---|---|
| `suricata_http_hacktool_user_agent.yml` | Network artifact | raw HTTP log | yes | an ordinary user agent |
| `triage_credential_dumping_tool_names.yml` | Tool | another sensor's alert | yes | an alert name without `mimikatz`, `lsass` or `credential dump` |
| `suricata_exfil_internal_to_external.yml` | TTP | another sensor's alert | yes | a signature outside `ET EXFIL` |
| `suricata_web_attack_allowed_from_external.yml` | TTP | another sensor's alert | yes | another category than `Web Application Attack` |
| `suricata_webshell_activity.yml` | TTP | another sensor's alert | yes | an alert with neither the word `webshell` nor the id `T1505.003` |
| `triage_brute_force_from_external_source.yml` | TTP | another sensor's alert | yes | an alert name without `brute force` |
| `triage_c2_beacon_to_external_destination.yml` | TTP | another sensor's alert | yes | an alert name without `C2` or `beacon` |

"External" matters: four of the rules filter on direction (transfer out, web
attack, brute force, C2), so traffic relayed through an internal host gets past
them.

## What this says

- **No rule sits on the bottom three levels.** None names an address, a domain
  or a hash, and a test refuses the common forms of them. The internal ranges in some
  rules describe our network, not the attacker's.
- **Each rule goes silent when the text it reads changes.** They are filters on
  what is already written down, not behaviour models.
- **Six of the seven borrow their level.** They describe a tool or a technique,
  but they read the verdict of Suricata or of an endpoint sensor. If that sensor
  does not see the attack, or names it otherwise, the rule has nothing to match.
  They add direction, outcome and priority; they do not add eyes.
- **The one rule on raw traffic depends on a header the attacker controls.** It
  catches sqlmap run with its defaults, whatever the version. In the sample it
  fired on a record that raised no IDS alert, so it earns its place, but its
  silence proves nothing.
- **Matching a class beats matching a name.** The web attack rule reads a
  category and holds for any signature in it. The web shell rule reads a name or
  an ATT&CK id and needs to lose both. The rules on a name alone break with the
  sensor's vocabulary.

## What to do next with it

1. Prefer a category or a technique id over a signature name when a sensor
   gives one.
2. The next rule worth writing reads raw records and describes behaviour, such
   as a server that starts more outbound connections than it ever does. That
   needs a count over time, which Sigma calls a correlation rule and this
   engine does not support yet (see Next in the README).
