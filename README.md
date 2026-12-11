# Threat Detection Engine

A local mini-SIEM that turns log events into prioritized alerts and investigation timelines. The seed-42 demo produces **18,600 events, 144 alerts, and 23 high-risk alerts**. It exercises all 14 rules and joins reconnaissance, brute force, a successful login, suspicious PowerShell, and a known-bad destination into one incident.

## Assumptions

- One trusted analyst uses the dashboard and API on one machine. The default bind is loopback.
- Linux, Windows, and macOS support Python 3.11+. Automated checks ran on Windows and Linux (WSL2).
- Log timestamps drive replay, detection windows, incidents, and timelines. Naive timestamps and off-hours baselines use UTC.
- HTTP ingestion requires an explicit key. The normal analysis pipeline uses local IOC files and SQLite.
- The standalone generator uses a fixed UTC anchor. Demo startup uses a current anchor and a fresh database.
- Alerts carry both YAML rule severity and a computed priority. The high-risk KPI counts computed High and Critical priorities.
- The analyst response buttons write simulation records to SQLite.

## Quickstart

Run from the repository root.

```sh
make setup
make demo
```

Open [the dashboard](http://localhost:8000). The live sample fills in over about 36 seconds. Open an alert to see its incident ID, score, timeline, raw events, triage controls, notes, simulated response actions, and MD and JSON export links. Each demo session prints the path where it keeps its trace and investigation state.

Run the equivalent commands on Windows PowerShell.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e '.[dev]'
.\.venv\Scripts\python.exe -m tde run --demo
```

On an offline machine, prepare the Python dependencies from a wheelhouse before starting. Runtime operation and dashboard assets are local. Set up day-to-day use through the [operations guide](docs/OPERATIONS.md).

## Architecture

```mermaid
flowchart LR
    A[File tail, replay, HTTP, optional UDP syslog] --> B[Bounded asyncio queue]
    B --> C[Parse into UTC common events]
    C --> D[Local IOC enrichment]
    D --> E[YAML rules and bounded behavior windows]
    E --> F[Allowlist, cooldown, incident linking, scoring]
    F --> G[(SQLite WAL)]
    C -->|Malformed| H[Dead-letter NDJSON]
    G --> I[FastAPI and SSE]
    I --> J[Dashboard and investigation]
    J -->|Triage, notes, simulated actions| G
```

| Stage | Module | Behavior |
| --- | --- | --- |
| Collect | `tde/collect` | File rotation and copy-truncate polling, timestamp-paced replay, bounded queue, optional loopback UDP |
| Analyze | `tde/parse`, `tde/intel` | Auth, common access, endpoint, firewall, JSON, syslog, optional Zeek and Wazuh |
| Detect | `tde/detect` | Match, count/distinct threshold, sequence, and configurable behavior analytics |
| Alert | `tde/alert`, `tde/correlate`, `tde/score` | Allowlist, suppressions, cooldown, durable incidents and priority |
| Investigate | `tde/investigate`, `tde/api`, `tde/web` | UTC timelines, triage and action audit, notes, exports, dashboard |

## CLI

```sh
. .venv/bin/activate
python -m tde run
python -m tde generate-data --seed 42
python -m tde replay data/samples/demo.ndjson --speed 0
python -m tde replay data/samples/auth.log --source auth --speed 10x
python -m tde rules list
python -m tde rules validate
python -m tde rules test data/samples/auth.log --source auth --rule-id privileged-user
python -m tde intel update
python -m tde export ALERT_ID --format json --output report.json
make test
```

The production profile is `config.production.yaml`. Configure your own input paths, generate a dashboard password hash, enable only the notification channels you intend to use, and install a service using the platform steps in the operations guide. Demo mode uses its own SQLite database, local fixture intel, and active demo rules.

`--speed 0` processes as fast as possible. Positive values multiply the clock speed and preserve elapsed event time. Pick **All time** in the dashboard for the fixed-date sample. Run a live collector and unpaced replay in separate sessions only when they use separate database paths. For the HTTP entry point, send logs to the running collector so they share one set of detection windows.

## Writing and testing rules

Add one file per rule under `rules/`. The worker sees new, changed, and removed files about once a second. It swaps in a validated snapshot and retains the previous snapshot after a failed reload. Changed rules start with empty detection windows. A stable rule ID retains its existing alert cooldown records.

```yaml
id: auth-sudo-denied
title: Sudo authentication denied
description: A monitored host logged a denied sudo action.
type: match
severity: medium
category: other
tags: [T1548.003]
logsource: auth
group_by: [host, user]
window: 60
enabled: true
confidence: 85
detection:
  event_action: sudo
  outcome: failure
```

| Rule type | Detection fields |
| --- | --- |
| `match` | Put the predicate directly in `detection`. |
| `threshold` | Use `where`, positive integer `count`, optional scalar `distinct`, and optional `instant` for an immediate alternative. |
| `sequence` | Use `first`, `then`, `count`, a shared `group_by`, and `window` in seconds. A successful sequence consumes its first-step history. |
| `behavior` | Use `where` and `analytic`: `off_hours`, `rate`, or `beacon`. The shipped rules show the supported tuning fields. |

A predicate ANDs its fields. Combine predicates with `all`, `any`, or `not`. Field operators are `eq`, `in`, `exists`, `contains`, and `contains_any`. Text matching ignores case and decodes URL escaping once. Scalar shorthand uses equality. Use `intel.field: {in: [dst_ip, dst_domain, url_domain]}` to restrict a match to the destination indicators. Use the canonical event field names from [the schema](tde/schema.py). Quote YAML strings such as `"on"` or `"no"` that YAML can interpret as booleans.

The shipped rules cover SSH brute force, password spraying, successful login after failures, suspicious PowerShell, malicious file indicators, SQL injection signatures, XSS and traversal signatures, web scanning, port scanning, bad destination indicators, privileged account changes, off-hours privileged logins, rate spikes, and periodic connections. `rules test` prints raw detections with line numbers. The live pipeline then applies alert policy and deduplication.

## Priority and incidents

The engine computes five contributions and stores them with the alert.

```text
points = severity_points         × weights.severity
       + asset_criticality       × weights.asset
       + max_intel_reputation    × weights.intel
       + rule_confidence         × weights.confidence
       + min(prior_rules, 3) / 3 × weights.correlation

score = clamp(round(points), 0, 100)
```

Severity points are Low 25, Medium 50, High 75, Critical 100. Asset criticality comes from the exact host name in `assets` or `asset_default`. The default confidence is 85. Intel reputation is a risk value from 0 to 100. Prior rules are distinct rule IDs already represented in the assigned incident within the correlation window. Priority bands are **Critical 85–100**, **High 68–84**, **Medium 45–67**, and **Low 0–44**.

Related alerts share a source IP or host/user pair within the incident window. Private, shared carrier, link-local, loopback, and unspecified source addresses require a matching host. Host-only or user-only keys are used when stronger context is absent. A bridging alert can merge existing incidents. Deduplication uses the rule ID plus its entity tuple and rolls repeated matches into an occurrence count during the sliding cooldown. The timeline shows incident alerts, same-host records, cross-host records sharing an unscoped source IP, and records from the same user when their host is unknown. Its ±15-minute window includes IOC hits and pins the triggering event into the result.

The 24-hour delta compares alerts from the most recent 24 hours with those from the preceding 24 hours. Dashboard severity filters use the YAML severity. Priority is shown separately in the queue and investigation.

## Measured replay

The current workload check used WSL2 x86-64 and Python 3.13.12 on the verification laptop. It measured pipeline startup through the last SQLite commit. Fixture generation, dashboard rendering, and network providers were outside this timing.

| Trace | Events | Alerts | Events/sec | CPU, one core |
| --- | ---: | ---: | ---: | ---: |
| 24h of benign combined access and auth-format logs, production rules | 13,104 | 0 false positives | 6,051 | 40.9% |
| Seed-42 staged detections, demo rules | 18,600 | 144 synthetic detections | 6,039 | 43.0% |

Peak process RSS across both traces was **50.8 MiB**. Idle pipeline CPU over a five-second sample was **0.30% of one core**. These are fixture results from one WSL2 host. Reproduce them with `python tools/validate_workload.py` after setup. The verification also ran a login-protected transient systemd service, restarted it between two auth fixture lines, and checked that both appeared exactly once and a backup was created.

The default demo mix was 44.4% brute force, 24.3% malware, 17.4% web attack, 11.8% reconnaissance, and 2.1% other. The top-four percentages use all 144 alerts as their denominator.

See [operating limits](docs/LIMITATIONS.md) for restart behavior, collector and alert coverage, platform validation, and local retention boundaries.

## Repository layout

```text
.
├── tde/
│   ├── collect/       # replay, live sources, deterministic generator
│   ├── parse/         # common event schema adapters
│   ├── detect/        # YAML, sliding windows, behavior
│   ├── intel/
│   ├── correlate/
│   ├── score/
│   ├── alert/
│   ├── store/
│   ├── investigate/
│   ├── api/
│   ├── web/           # HTML, CSS, vanilla JavaScript, SVG
│   ├── cli.py
│   ├── config.py
│   ├── schema.py
│   └── logging_utils.py
├── rules/             # 14 YAML rules
├── data/
│   ├── intel/         # fictional indicators
│   └── samples/       # small auth replay fixture
├── tests/
├── docs/
├── config.yaml
├── Makefile
├── Dockerfile
├── compose.yaml
└── pyproject.toml
```
