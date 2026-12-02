# Database setup

Both components use SQLAlchemy. **SQLite** is the default and needs no setup. Files are created on
first start:

| Component | File | Created by |
|---|---|---|
| TaskFlow | `target_app/instance/target.db` | `python -m target_app.backend.app` or `scripts/init_db.py` |
| Sentinel SOC | `soc_platform/instance/soc.db` (WAL mode) | `python -m soc_platform.backend.app` or `scripts/init_db.py` |

```bash
python scripts/init_db.py      # idempotent: schema + initial accounts
```

Initial passwords are random unless set in `.env` (`TARGET_ADMIN_PASSWORD`, `SOC_ADMIN_PASSWORD`,
`SOC_ANALYST_PASSWORD`). They are written to `target_app/instance/initial_admin_credentials.txt`
and `soc_platform/instance/initial_credentials.txt`.

Reset: stop both apps, delete the two `instance/` folders and `target_app/logs/*.jsonl`, then start
again.

## PostgreSQL (optional)

```bash
pip install "psycopg[binary]"
createdb sentinel && createdb taskflow
# .env
SOC_DATABASE_URL=postgresql+psycopg://USER:PASS@localhost:5432/sentinel
TARGET_DATABASE_URL=postgresql+psycopg://USER:PASS@localhost:5432/taskflow
```

## SOC schema

| Table | Purpose | Key relationships |
|---|---|---|
| `soc_users` | analysts/admins (role-based access) | — |
| `app_logs` | normalised application events | indexed `(source_ip, ts)`; `origin` live/upload |
| `network_logs` | connection flows (`capture_source` scapy/telemetry/upload) | indexed `(src_ip, ts)` |
| `security_events` | standardised agent output | `incident_id → incidents`; `related_log_ids → app_logs/network_logs` |
| `incidents` | correlated incidents, timeline, explanation, campaign | 1─* `security_events`, 1─* `threat_detections`, 1─1 `alerts` |
| `threat_detections` | ML + risk evaluation (features, probabilities, explanation) | `incident_id → incidents` |
| `alerts` | one per incident; status new/acknowledged/resolved | `incident_id` (unique), `detection_id` |
| `notifications` | n8n outbox with retries | `alert_id → alerts` |
| `response_actions` | admin-approved block/unblock with result | `alert_id`, `incident_id` |
| `agent_status` / `agent_history` | live state + 5-second processing history per agent | — |
| `ml_models` | model registry: version, metrics, data note, active flag | — |
| `upload_jobs` | uploaded files and parse results | origin `upload:<id>` |
| `sim_sessions` | registered simulation runs (labels simulated traffic; ML ground truth) | — |

## TaskFlow schema

`users` (role, lockout) · `user_sessions` (sid hash, expiry, revocation) · `failed_logins` ·
`notes` (tasks) · `support_tickets` · `activity` (user-visible feed) · `blocked_ips` (approved SOC
responses).
