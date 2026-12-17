# Example lists

**These lists are short illustrative examples. They are not complete, and they
are not maintained as feeds.** They exist so that the synthetic traces in
`traces/` exercise every signal, and so that a reader can see the shape of the
data each rule expects.

A real deployment replaces every one of them:

| File | What a deployment should use instead |
| --- | --- |
| `tor_relays.txt` | The published Tor relay list, refreshed at least hourly. A static file goes stale within hours. |
| `tunnels.txt` | A maintained list of tunnelling providers, plus whatever the local threat model adds. |
| `oast.txt` | The out-of-band callback services the local red team actually uses, plus public ones. |
| `disposable.txt` | A maintained disposable-address list. These run to tens of thousands of domains. |
| `captcha.txt` | The CAPTCHA and bot-check providers seen in the local traffic. |
| `paste_hosts.txt` | The paste, gist and snippet hosts reachable from the range. |
| `ip_lookup.txt` | The "what is my address" services seen in the local traffic. |

Format: one entry per line. Blank lines and lines starting with `#` are ignored.
Entries are matched case-insensitively. Domain lists match a host and any
subdomain of it, on a label boundary, so `ngrok.io` matches `a.ngrok.io` but not
`notngrok.io`. `tor_relays.txt` is matched against IP addresses as well as names.

The addresses in `tor_relays.txt` are from the documentation ranges reserved by
RFC 5737 and RFC 3849. They are not real relays, and listing a real relay
address in a public repository would be both useless and unkind.
