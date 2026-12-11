# Collection, API, and integrations

## Input and configuration

The engine reads `config.yaml`. Put `--config /path/to/config.yaml` before the subcommand to use a different file. Relative config paths resolve from that file's directory. Override settings with `TDE_` followed by the uppercase field name. Collections and mappings use YAML syntax in environment values. Set `TDE_INGEST_KEY` through your shell or service manager to activate ingestion.

| Source | Input |
| --- | --- |
| `auth` | RFC 3164-style or ISO-prefixed Linux auth. Includes sshd failed/accepted login, sudo, useradd and usermod. For syslog lines without a year, the year is inferred from receipt time. |
| `web` | Nginx or Apache combined access logs. |
| `endpoint` | Sysmon/Windows-style JSON with `System` and `EventData` or flat event fields. |
| `network` | Firewall key-value records with `SRC`, `DST`, optional `SPT`, `DPT` and `ACTION`. Common normalized network JSON also works. |
| `json` | A JSON object per line, with optional fields such as `@timestamp`, `host`, `source_type`, and `event_action`. |
| `syslog` | Common RFC 3164 and RFC 5424 syslog messages. |
| `zeek` | Standard tab-delimited `conn.log` column order or Zeek JSON. Set `enable_zeek: true`. |
| `wazuh` | Wazuh alert JSON, including common Windows and auth wrappers. Set `enable_wazuh: true`. |

The default `auto` detects common record shapes. Use explicit source values when a log group has a known format. For file collection, configure tails like this and launch `python -m tde run`.

```yaml
tails:
  - path: /var/log/auth.log
    source: auth
    from_start: false
  - path: /var/log/nginx/access.log
    source: web
    from_start: false
syslog_port: 0
```

Set `from_start: true` to read existing records on startup. Use an account that can read the nominated files. Set `syslog_port: 5514` to listen on UDP loopback. Full UDP queues drop packets and count those drops. HTTP and file/replay producers wait for queue capacity. Malformed records are counted and appended to `dead_letter` as NDJSON with a reason and bounded raw value.

`allowlist` accepts exact IPs or CIDRs and checks event source and destination. An allowlisted event is stored and enriched, then skipped by the detector. A suppression is a mapping with `rule_id` (or `"*"`), `field` (`src_ip`, `dst_ip`, `user`, or `host`) and exact `value`.

## HTTP API

| Method and path | Purpose |
| --- | --- |
| `GET /api/stats` | KPIs, 24 hour buckets, top four categories |
| `GET /api/alerts` | Alert queue, filters `severity`, `status`, `hours`, and pagination `limit`, `offset` |
| `GET /api/alerts/{id}` | Alert, triggering event, analyst notes, action and status history |
| `GET /api/alerts/{id}/timeline` | Events, intel hits and related alerts inside ±15 minutes |
| `PATCH /api/alerts/{id}` | JSON fields `status`, `note`, optional `action: {"type":"block_ip","ip":"192.0.2.10"}` |
| `GET /api/alerts/{id}/report?format=md` | Download Markdown or choose `format=json` |
| `GET /api/rules` | Validated rule inventory |
| `POST /api/ingest?source=auto` | Keyed JSON object, JSON array, NDJSON or text lines |
| `GET /api/stream` | SSE `update` notifications. Fetch current view after a notification or reconnect. |

Ingress accepts at most 256 records and 1 MiB per request. A 202 response confirms queue admission. Read stats and dead letters for parse results. All alert times are UTC. Triage moves from `new` to `investigating` to `resolved` or `false_positive`. Use `allowlist_ip` to record a simulated allowlist action.

```sh
export TDE_INGEST_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m tde run &
engine_pid=$!
# After Uvicorn reports startup, use the shell-generated key.
curl http://localhost:8000/api/ingest \
  -H "X-API-Key: $TDE_INGEST_KEY" \
  -H 'Content-Type: application/x-ndjson' \
  --data-binary '{"source_type":"generic","host":"demo-host","message":"heartbeat"}'
curl http://localhost:8000/api/stats
# When finished, stop that engine.
kill "$engine_pid"
```

## Threat intelligence

Each `data/intel/*.json` file holds an array of objects with `kind` (`ip`, `domain`, `url`, or `hash`), `value`, `reputation`, and optional `feed`. The filename is used when the feed name is omitted. Exact matches are enriched with their matched event field. Domains ignore case and a trailing dot. URLs ignore fragments and default ports. Hashes use case-insensitive exact matching. Local edits reload in the running process. The shipped feed uses reserved domains, a documentation IP, and a fictional hash.

For an optional free feed, set `intel_feed_url` to a trusted HTTPS endpoint serving the same JSON array or transform an upstream feed into that format first. Run `python -m tde intel update --fetch`. The engine validates the full download before replacing its cached local feed. Provider lookup is enabled with `TDE_ENABLE_REMOTE_INTEL=true` and `TDE_ABUSEIPDB_KEY` and/or `TDE_VIRUSTOTAL_KEY`. It can send public IPs to AbuseIPDB and file hashes to VirusTotal. Local IOC matches take precedence. Only positive reputation scores of at least 20 become IOC matches. Lookups share a 15-second throttle and cache results and misses for `intel_cache_ttl` seconds.

## Optional deployment

- **Zeek**. Set `TDE_ENABLE_ZEEK=true`, then tail or replay a standard `conn.log` with `--source zeek`. TSV headers are skipped. JSON output is preferable when column layout varies.
- **Wazuh**. Set `TDE_ENABLE_WAZUH=true`. Tail the manager's `alerts.json` with `source: wazuh`, or send its alert objects as NDJSON.
- **ELK**. A Logstash input can read the original logs in parallel and preserve a source tag. To forward to this engine, configure an HTTP output with the canonical event object, `X-API-Key`, and batches within the ingest limits. For downstream storage, export investigation JSON or use a trusted client that polls the alerts endpoint and upserts by alert ID.
- **Prometheus and Grafana**. Set `TDE_ENABLE_METRICS=true` and scrape `http://127.0.0.1:8000/metrics`. Import [grafana-dashboard.json](grafana-dashboard.json) into Grafana and select the Prometheus data source. Metrics count analyzed events, alerts created, malformed records and dropped UDP datagrams.
- **Docker Compose**. Run `docker compose --profile local up --build` for a local demo. Port 8000 is published on loopback; a named volume keeps investigation data. Use `docker compose --profile local down` to stop the service.
