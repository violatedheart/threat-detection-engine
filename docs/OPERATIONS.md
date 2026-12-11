# Operating the Threat Detection Engine

## First-day setup

1. Install Python 3.11 or newer. On Debian-derived systems install the matching `python3-venv` package if `ensurepip` is missing. On Linux or macOS run `make setup` from the project directory. On Windows use the PowerShell commands below.
2. Run the password generator and save its printed line under `TDE_DASHBOARD_PASSWORD_HASH` in `.env`. The production profile also accepts an optional separate `TDE_INGEST_KEY` for trusted HTTP producers. Keep the secrets file private. Use `chmod 600 .env` on Unix or an ACL limited to the operator/service account on Windows.
3. Copy `config.production.yaml` to `config.local.yaml`. Keep it next to the rules directory or set absolute paths. Configure the files and host labels you can read as the service user. For Linux, the starter profile tails auth.log and falls back to SSH-related journal units when auth.log is unavailable at startup.
4. Start in the foreground with `python -m tde --config config.local.yaml run`. Check `/readyz`, sign in at [localhost:8000](http://localhost:8000), and check **Source health**. Stop the foreground instance before installing a background service.
5. Install the background service for your platform. The service launcher requires dashboard login and enables daily retention and backups.
6. Run `python -m tde --config config.local.yaml tune-report` after the first week and review repeated detections before changing thresholds. The production profile stores alerts during its seven-day learning period and pauses notifications.
7. If you want Telegram, SMTP, or a webhook, enable that channel intentionally and run the corresponding notification test.

```sh
. .venv/bin/activate
python -m tde password-hash
make install-service CONFIG=config.local.yaml
```

## Linux systemd service

The default installer is a user unit. Run it from the same unprivileged account that owns the config and runtime state. Use a system unit for an engine that must start during boot before operator login. Set up a dedicated `tde` system account, put the app and virtual environment in a stable deployment directory such as `/opt/tde`, grant `tde` access to the config, rules, secrets file, and selected logs, then run `sudo make install-service SERVICE_SCOPE=system CONFIG=config.local.yaml` there. The system service runs as `tde`, with writable state under `/var/lib/tde`. Use `make uninstall-service` with the same scope to remove either unit. The installer preserves the database and backup files.

Inspect the permissions of each target log. On Debian and Ubuntu `adm` commonly grants read access to text logs. `systemd-journal` grants access to the system journal on many distributions. Prefer the narrowest existing group or a read-only ACL on the required directories and files, including newly rotated files. Refresh the service user's session after changing group membership. Check permissions as the service account, and keep the engine unprivileged. [journalctl documentation](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)

```sh
systemctl --user status threat-detection-engine
journalctl --user -u threat-detection-engine -n 80
curl -fsS http://127.0.0.1:8000/readyz
```

For a user service that should start before login, use the system unit or have the administrator enable user lingering. Namespace protections available to user units depend on the host. [systemd execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)

## Windows Scheduled Task

Use PowerShell in the extracted project directory.

```powershell
python -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -e '.[dev]'
& $py -m tde password-hash
& $py -m tde --config config.local.yaml service install
Get-ScheduledTask -TaskName threat-detection-engine
```

The install command starts the task and schedules it for the operator's logon with limited privileges. Remove it with `& $py -m tde --config config.local.yaml service uninstall`. The Windows profile reads System and PowerShell Operational directly, under the running account. It persists a committed record cursor per channel. **Source health** reports channels that are unavailable or unreadable. Add Security or Sysmon explicitly when the channel is present and readable. For a file tail, use a readable path, a host label when needed, and the optional platform filter. [Windows Event Log query interface](https://learn.microsoft.com/en-us/windows/desktop/WES/querying-for-events)

```yaml
tails:
  - {path: 'C:/logs/access.log', source: web, host: web-lab, platforms: [windows]}
windows_events:
  channels: [System, Microsoft-Windows-PowerShell/Operational]
  history_hours: 24
  poll_seconds: 15
journal: {enabled: false, fallback_auth: false}
```

## macOS LaunchAgent

Use `make setup` and the same password and production-config steps above. Use `make install-service CONFIG=config.local.yaml` from the signed-in macOS account. Check `launchctl print gui/$(id -u)/org.local.threat-detection-engine`. The LaunchAgent starts at login and restarts after failure. Use `make uninstall-service CONFIG=config.local.yaml` to remove it. Point `tails` at readable nginx/Apache logs, a syslog file if available, or a local NDJSON export normalized to the event fields. Unified Logging access and redaction depend on the exporter and the macOS account. The macOS launcher definition was tested without a running Mac.

## Day-to-day collection

Set `from_start: true` before attaching a file if you want existing contents. After the first checkpoint, the cursor takes precedence. The collector holds open renamed files, identifies available uncompressed rotated generations, and checks the byte boundary for copy-truncate. A complete input record and its checkpoint commit together. Keep enough uncompressed rotations to cover expected downtime. Set `host` on a file tail if its format has no hostname. Optional Linux journal follow stores its cursor with each processed event and resumes with `--after-cursor`. [journalctl cursor and JSON options](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)

Parser names include `auth`, `syslog`, `web`, `endpoint`, `json`, `journal`, `audit`, `winevent`, `network`, `zeek`, and `wazuh`. The native Windows collector uses XML event records. Zeek and Wazuh parsers require their config flags. For auditd file-change detections, configure your approved read-only ingestion of audit records keyed `tde_persistence` or `tde_ssh_keys`. Normalized endpoint input can also use `event_action: file_change` and `file_path`.

Watch the dead-letter count and inspect the NDJSON mirror locally. Protect it like the original logs. `/healthz` checks liveness and `/readyz` checks the worker and database. The authenticated `/api/health` and **Source health** panel include recent input, malformed-rate totals, queue depth, and database size. Set `source_silent_minutes` or a file's `silent_minutes` for expected frequent inputs. A silent source produces a notification only through enabled channels.

API ingestion requires `X-API-Key`. Send up to 256 authorized records per request. A 202 response means the request entered the bounded queue. Use file or journal collection for durable local resume. Dashboard sessions use a salted PBKDF2-HMAC-SHA256 hash, a session cookie, and a per-session CSRF token for mutations. [Password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) [CSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

## Notifications and intel

- Telegram uses `TDE_TELEGRAM_TOKEN` and `TDE_TELEGRAM_CHAT_ID`. Set `notifications.telegram.enabled: true`, check the dashboard URL in config, then run `python -m tde --config config.local.yaml notify test --channel telegram`. The test sends immediately when explicitly invoked.
- Email uses `TDE_SMTP_FROM`, `TDE_SMTP_TO`, and optionally `TDE_SMTP_USER` and `TDE_SMTP_PASSWORD`. Set the SMTP server, port and TLS mode under `notifications.email`. A TLS session is required before authentication.
- Webhooks use `TDE_WEBHOOK_URL`. Enabled channels have a priority floor, cooldown, and delivery cap. Set `daily_digest: true` for one summary of due alerts per channel each UTC day. All transports retry through the durable outbox.
- Place JSON IOC files in the local intel directory. Use `intel_daily_fetch: true` and a trusted HTTPS `intel_feed_url` to refresh a compatible JSON feed once a day. Local files remain available during fetch failures. Optional provider lookups require `enable_remote_intel: true` and a configured API key. They can send eligible public IPs or file hashes to the respective provider. Set `geoip_file` for an offline CSV map with `network,country,asn` columns.

## Backup, restore, and upgrade

Daily service maintenance snapshots the database and redacted config before pruning. Backups use SQLite's online backup interface. The default rotation is seven days. To take a manual snapshot or restore to fresh paths:

```sh
python -m tde --config config.local.yaml backup
python -m tde restore /path/to/snapshot --to /path/to/restored.sqlite3 --config-out restored.yaml
```

An upgrade starts with a backup and a clean service stop. Install the updated project in the same virtual environment, keep the operator's config and secrets file, then start the service. The engine applies additive schema migrations at startup. Verify ready status, the source health list and a known alert or log record. For rollback, use the pre-upgrade snapshot with a previous engine version and retain both database files until verification completes.

Keep backups protected as sensitive log data. Restore to a fresh path first, verify contents, then stop the service and point a reviewed config at the restored DB. Restore secrets separately and check any relative config paths. Maintenance applies the configured raw/event and alert windows, rolls counts into UTC daily summaries, and uses WAL checkpoints and VACUUM when reclaiming space. If the file cap is exceeded, maintenance expires the oldest records until it reaches the cap or the remaining metadata floor.

## Ten-minute analyst routine

1. **Minutes 0–2.** Check readiness, sources flagged silent, queue depth, malformed rate, and feed age.
2. **Minutes 2–5.** Open **Needs triage**. Review Critical and High priority first. Compare rule evidence with nearby raw records and other alerts in the incident.
3. **Minutes 5–8.** Mark disposition and record an analyst note. When expected activity repeats, apply the False Positive suppression with a narrow entity scope and an expiry.
4. **Minutes 8–10.** Review the tuning report, backup timestamp, and persistent queue or notification failures. Export the filtered queue as CSV or download an alert report for handoff.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Login page unavailable | Check the service's error output, port ownership and `/readyz`. Validate the hash and secrets-file permissions without printing secret values. |
| Source has no events | Check the actual file path, group permissions, from-start choice, rotate patterns and journal unit selectors. |
| Malformed rate rose | Verify parser selection and time format. Inspect a few local dead letters. |
| No notifications | Check learning period, priority minimum, enabled channel, and recipient settings. Review outbox errors locally and request a channel-specific test. |
| Maintenance cannot shrink DB | Check retained evidence volume, free disk headroom for VACUUM, active readers holding WAL pages and the configured cap. |
| Service starts on one platform only | Check native manager status and virtual-environment Python path. Windows and macOS user launchers start after sign-in. |

## Optional integration

Import [grafana-dashboard.json](grafana-dashboard.json) and enable metrics with `TDE_ENABLE_METRICS=true`. On an authenticated deployment, configure a trusted local metrics integration or keep the dashboard health panel as the primary view. Zeek, Wazuh and ELK can use read-only source files or a locally keyed ingest adapter. The optional Linux container profile uses a read-only input mount and host-loopback networking. Native service launchers are the primary Windows and macOS deployment paths.

For the Linux Docker Engine, set `TDE_HOST_LOG_DIR`, `TDE_HOST_LOG_GID`, and the dashboard password hash in the shell or Docker's local `.env`, then run `docker compose -f compose.logs.yaml --profile logs up --build`. The profile listens on host loopback, reads `auth.log` under the mounted directory, and keeps retention state in a named volume. Use the owning group ID of that host log file. Notifications remain off in the supplied profile.
