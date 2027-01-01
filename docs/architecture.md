# Architecture

Argus is a batch log triage tool. It reads files, applies deterministic rules, and writes reports. It does not sit inline, store events, or change firewall state.

## Pipeline

```
log files
   │
   ▼
parser  ── combined access log or OpenSSH/syslog
   │
   ▼
normaliser  ── URL-decode, unify \ and /, strip SQL comments
   │
   ▼
event rules (YAML)  ── SQLi, XSS, traversal, probes, scanner UA, failed SSH login
   │
   ▼
correlation  ── same IP + time window; SSH brute force by sliding count
   │
   ▼
reports / optional block-list suggestions
```

## Parsing

Web lines use the combined log format, including the common variant without Referer and User-Agent. The request target is split into path and query.

Authentication lines accept classic syslog timestamps (`Aug 24 10:05:22`) and ISO-8601 prefixes. Syslog lines have no year; `syslog_year` in the config supplies it. Supported sshd messages include failed password or public key, accepted login, invalid user, preauth close, and PAM authentication failure. `sudo` lines are parsed and ignored by detection.

A single failed SSH login is an event match (`ssh_failed_login`, severity low). It is not an incident.

## Normalisation

Attack payloads are often percent-encoded, sometimes twice. Argus decodes up to `decode_rounds` times, converts backslash runs to `/`, removes `/* ... */` comments, and collapses whitespace. Rules match the normalised request, path, query, or User-Agent named in the rule's `targets`.

Scanner User-Agent rules run independently of payload rules. A sqlmap request that also contains SQL injection is labelled with both `sqli` and `scanner_ua`.

## Rules

Event rules and correlation rules live in YAML:

- `id`, `title`, `log_type`, `severity`, `mitre`
- `patterns` and `targets`, or `match.action` for auth events
- `incident: false` for markers that should not open an incident by themselves

Correlation rules add behaviour that a single line cannot express. `ssh_brute_force` counts failed logins from one IP inside a sliding window. Defaults are 5 failures in 300 seconds. `ssh_success_after_bruteforce` raises the incident to critical when that IP then authenticates successfully.

Web findings from the same IP are clustered when consecutive events fall inside `correlation.window_seconds`.

## Block-list suggestions

Suggestions are optional (`--blocklist`). An address is omitted when it is:

- loopback, link-local, multicast, CGNAT, RFC 1918, or IPv6 unique-local
- listed in `allowlist` (IP or CIDR)
- below `blocklist.min_severity`

Documentation ranges such as `203.0.113.0/24` are treated as suggestable so sample logs can demonstrate the feature. Argus prints suggestions; it does not apply them.

## Evaluation

`argus evaluate data/labelled` scores each rule as a binary classifier.

- `events.jsonl` scores event rules on single lines.
- `sessions.jsonl` scores correlation rules on short multi-line sessions.

Precision is TP / (TP + FP). Recall is TP / (TP + FN). The committed sample is small and synthetic. It exists to keep the rules honest and to make regressions visible.

## Optional HTTP API

`argus serve` exposes `/health`, `/v1/rules`, and `/v1/analyze`. It calls the same pipeline as the CLI. The API extra is not required for local triage.

## Limits

- Combined access logs and a subset of OpenSSH/sudo messages only.
- Signature rules, not a WAF and not anomaly detection over baselines.
- No gzip input, no live tail, no automatic blocking.
- Syslog year must be configured when the file does not include one.
