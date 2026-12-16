# Detection rules

A finding is an **indicator**, not a verdict. A rule that matches does not mean
malware, compromise or attack, and a capture with no findings is not shown to be
harmless. The thresholds are heuristics that have **not been validated on real
traffic**.

## How detection runs

- Automatically after an analysis, or with **Run detection** in Detection Findings.
- On the latest completed Zeek run (connections) and TShark run (DNS queries;
  Zeek's DNS records are used if there is no TShark run). Without a Zeek run only
  NET-003 is evaluated, and the view says so.
- A new pass replaces the findings of that evidence and is written to the audit
  log. Cancelling keeps the previous findings.
- The same input and thresholds give the same findings.
- There is one finding per rule and subject, covering every period that matched.

## Rules

Default values are in brackets. All time windows slide.

| Rule | Triggers when | Severity | Confidence |
|---|---|---|---|
| NET-001 Repeated failed connection attempts | `min_attempts` [10] failed TCP attempts from one source to the same address and port within `window_s` [60] | low | 0.6 |
| NET-002 Port scan indicator | within `window_s` [60], failed attempts from one source cover `min_ports` [20] ports on a host, or `min_hosts` [20] hosts on a port, and those are at least `min_failed_ratio` [0.7] of the ports or hosts tried | medium | 0.6 |
| NET-003 Unusual DNS query activity | `min_queries` [100] lookups from one source within `window_s` [60]; or `min_subdomains` [30] different names under one domain within that window; or a label longer than `max_label_length` [50] | low | 0.4 |
| NET-004 Periodic connection pattern | at least `min_connections` [8] from one source to one service, median interval at least `min_interval_s` [5], and `min_regular_ratio` [0.8] of the intervals within `max_deviation` [0.1] of the median | low | 0.4 |
| NET-005 Unusual connection volume | `min_connections` [500] from one source within `window_s` [60]; or `min_bytes` [100000000] payload bytes from one source to one destination over the whole capture | informational | 0.3 |

A failed attempt is a TCP connection that Zeek reports as `S0`, `REJ`, `RSTOS0`
or `SH`. Severity is fixed per rule. Confidence is a judgement about how specific
the rule is, not a computed probability.

## Legitimate causes and blind spots

| Rule | Can be legitimate | Does not see |
|---|---|---|
| NET-001 | stopped service, firewall, retrying client | UDP |
| NET-002 | monitoring, inventory, vulnerability management | UDP, scans slower than the window, horizontal scans hidden among many successful hosts on the same port |
| NET-003 | CDNs, security products, resolvers | suffixes such as `co.uk` count as one domain; reverse lookups are ignored for names and labels. Version 2: for the rate, one name asked with different record types within a second is one lookup, and `.local` names are not counted |
| NET-004 | update checks, NTP, monitoring, heartbeats | heavily randomized intervals; short UDP periods, which Zeek merges into one connection |
| NET-005 | backup, upload, proxy, busy server | anything relative to a normal baseline; bytes are Zeek's estimate |

## Evidence

Each finding links the connections or DNS events that support it: at most 500 are
stored, and the total is always shown. Frame numbers come from the event itself or
from a correlation. For a connection they are looked up in the packets by the
same addresses and ports within its time span. That is an inference and is
labelled so, or `ambiguous` if several connections share those endpoints then.

## Changing thresholds

Use the **Settings** screen, or put in `settings.json` only the values to override:

```json
{ "detection": { "NET-002": { "min_ports": 50 }, "NET-003": { "min_queries": 500 } } }
```

An unknown rule or name, or a value out of range, stops the application with an
error instead of falling back to the default. The thresholds used are saved with
every finding.
