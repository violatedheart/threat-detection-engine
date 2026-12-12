# Threat Detection Engine

A local monitoring and investigation tool for Windows, Linux, and macOS. It reads the logs you connect, detects activity worth investigating, and keeps alert evidence, timelines, and analyst notes in SQLite. Response actions are simulations recorded in the database.

[![Download v1.0.0 ZIP](https://img.shields.io/badge/Download%20v1.0.0%20ZIP-0B5FCC?style=for-the-badge&logo=github&logoColor=white)](https://github.com/violatedheart/threat-detection-engine/releases/download/v1.0.0/threat-detection-engine.zip)
[![Download Windows 64-bit installer v1.0.1](https://img.shields.io/badge/Windows%20x64-v1.0.1-0B5FCC?style=for-the-badge)](https://github.com/violatedheart/threat-detection-engine/releases/download/v1.0.1/threat-detection-engine-1.0.1-windows-x64-setup.exe)
[![Download Mac Apple Silicon installer v1.0.1](https://img.shields.io/badge/macOS%20Apple%20Silicon-v1.0.1-0B5FCC?style=for-the-badge)](https://github.com/violatedheart/threat-detection-engine/releases/download/v1.0.1/threat-detection-engine-1.0.1-macos-arm64.dmg)
[![Download Mac Intel installer v1.0.1](https://img.shields.io/badge/macOS%20Intel-v1.0.1-0B5FCC?style=for-the-badge)](https://github.com/violatedheart/threat-detection-engine/releases/download/v1.0.1/threat-detection-engine-1.0.1-macos-x64.dmg)

![Security overview dashboard with alert totals, an hourly chart, source health, and recent alerts](docs/dashboard-preview.png)

*Dashboard preview with illustrative data.*

## First run

### Install without Python

Get the installer for your computer from the [latest release](https://github.com/violatedheart/threat-detection-engine/releases/latest).

- **Windows 64-bit** Run the setup executable and open **Threat Detection Engine** from the Start menu.
- **macOS** Open the disk image for your Mac's chip (Apple Silicon or Intel), drag **Threat Detection Engine** to Applications, and open it.

Choose a dashboard password on the first launch. The app opens the local dashboard in your browser. Sign in as **analyst** with that password. Use **Quit** in the launcher to stop the local engine.

The Windows installer is unsigned and the macOS app is not Apple-notarized. Your operating system may show a publisher verification prompt.

### Run from the source ZIP

Extract the ZIP, open a terminal in the extracted `threat-detection-engine` folder, and use Python 3.11 or newer.

**Windows PowerShell**

```powershell
python -m venv .venv
$tdePython = '.\.venv\Scripts\python.exe'
& $tdePython -m pip install -e '.[dev]'
& $tdePython -m tde password-hash
```

**macOS or Linux**

```sh
make setup
. .venv/bin/activate
python -m tde password-hash
```

Create a private `.env` next to the config and set `TDE_DASHBOARD_PASSWORD_HASH` to the generated hash. Use `chmod 600 .env` on Unix or a user-only ACL on Windows. Start with `python -m tde run` in the active environment, or `& $tdePython -m tde run` in the PowerShell example. Sign in as **analyst** at [localhost:8000](http://localhost:8000).

The default profile reads Windows System and PowerShell Operational events, Linux auth.log with a journald fallback, or a readable macOS system log. On Windows it starts with up to 24 hours of available history and then resumes from SQLite checkpoints. Add Security explicitly when the running account has read access. A new live database is created under `data/runtime/live`.

## Problems it helps investigate

| Problem | Input | What to review |
| --- | --- | --- |
| A Windows service repeatedly fails | Windows System | The service name, host, source event record IDs, and nearby system events. |
| Windows restarts unexpectedly | Windows System | The Kernel-Power timestamp and preceding errors. Compare these with Reliability Monitor to investigate the cause. |
| A Windows service or user account appears | System and Security, where readable | Compare the service image path, account, and originating event with approved changes. |
| Repeated failed remote sign-ins | Windows Security or Linux auth logs | Look at the source address, targeted accounts, and nearby successful sign-ins. |
| Application errors or unusual web requests | Nginx or Apache combined access logs | Review HTTP 5xx spikes, POST floods, and unexpected administrator user agents. Set a host label on each web tail. |
| A monitored log source stops reporting | Your configured local inputs | Use **Source health** to check last input, permission failures, and parse errors. |

## Use it day to day

- Open **Source health** to verify input. Open an alert in **Needs triage** and use **Why it fired and next steps** to locate the exact input event and investigate it.
- Use `config.production.yaml` for the fuller rule preset or select rules through `rule_overrides`. Review `python -m tde tune-report` before changing a threshold or suppressing a recurring alert.
- Replay a copy of your own logs with `python -m tde replay /path/to/your.log --source auto --speed 0`. Set `TDE_DATABASE` and `TDE_DEAD_LETTER` to isolated scratch paths for testing or backfill review.
- Local intel starts empty. Add approved JSON feeds under `data/intel`. External lookup and notification channels require explicit configuration.
- Linux systemd, Windows Scheduled Tasks, and macOS LaunchAgents can run the engine in the background. See the [operations guide](docs/OPERATIONS.md) for service setup, source permissions, backup, restore, and tuning.

## Architecture

```mermaid
flowchart LR
    A[Windows channels, file tails, journald, replay, HTTP] --> B[Bounded input queue]
    B --> C[UTC normalization and local intel]
    C --> D[YAML rules and behavior windows]
    D --> E[Suppression, incident linking and scoring]
    E --> F[(SQLite events, checkpoints and alerts)]
    F --> G[Authenticated dashboard, timeline and exports]
    F --> H[Opt-in notification outbox]
```

## Rules and scoring

Add one YAML rule per file under `rules/`. The worker checks for changes about once a second and retains the last valid rule set when an edit fails validation. Set `id`, `title`, `description`, `severity`, `category`, `type`, and `detection`. Read the [shipped rule definitions](rules/) and [event schema](tde/schema.py) for valid fields.

| Rule type | Detection fields |
| --- | --- |
| Match | A predicate directly under `detection`. |
| Threshold | `where`, `count`, optional `distinct` and `instant`. |
| Sequence | `first`, `then`, `count`, and a shared `group_by` in the rule. |
| Behavior | `where` and an analytic such as `off_hours`, `rate`, `beacon`, `new_origin`, or `unusual_agent`. |

Combine conditions with `all`, `any`, or `not`. Field operators include `eq`, `in`, `exists`, `gte`, `contains`, and `contains_any`. Run `python -m tde rules list`, `python -m tde rules validate`, and `python -m tde rules test /path/to/your.log --source auth --rule-id RULE_ID` before enabling an edit.

```text
points = severity_points          × weights.severity
       + asset_criticality        × weights.asset
       + max_intel_reputation     × weights.intel
       + rule_confidence          × weights.confidence
       + min(prior_rules, 3) / 3   × weights.correlation
score  = clamp(round(points), 0, 100)
```

Severity points are Low 25, Medium 50, High 75, and Critical 100. Asset criticality uses the named host in `assets` or `asset_default`. Prior rules are distinct rules already in the incident within the configured window. Priority bands are Low 0–44, Medium 45–67, High 68–84, and Critical 85–100.

Related alerts share a source IP or host/user pair within the incident window. Private and other host-scoped IP addresses require a matching host. Deduplication rolls repeated rule-and-entity matches into an occurrence count during the cooldown. The investigation view shows the triggering event and related records within ±15 minutes.

The [operating limits](docs/LIMITATIONS.md) explain platform coverage and retention boundaries. Run `python -m pytest` and `python -m ruff check .` to verify a checkout. Tests create their fixtures separately from runtime storage.
