# n8n integration

The SOC's **Alert & Response Agent** writes every alert at or above `N8N_MIN_SEVERITY`
(default `critical`) to a `notifications` outbox. A background notifier POSTs each one to
the n8n webhook with a 3-second timeout and retries with back-off (5s, 30s, 2m, 10m; max
4 attempts). If n8n is down, notifications stay `failed`/`pending` in the outbox and every
other part of the platform keeps working. You can retry from **Settings → Notification outbox**.

## 1. Run n8n locally

```bash
# Option A — Node.js 18+ installed
npx n8n                     # UI on http://localhost:5678

# Option B — Docker
docker run -it --rm -p 5678:5678 -v n8n_data:/home/node/.n8n docker.n8n.io/n8nio/n8n
```

## 2. Import the workflow

1. Open http://localhost:5678 and create the owner account.
2. **Workflows → Import from File** → choose `n8n/critical_alert_workflow.json`.
3. The workflow is: `SOC Alert Webhook (POST /webhook/soc-critical-alert)` → `Is Critical?` →
   `Format Notification` → `Send Email`.
4. Click **Activate** (top-right toggle). The production URL is
   `http://localhost:5678/webhook/soc-critical-alert` — this is the SOC default
   (`N8N_WEBHOOK_URL`). While testing in the editor ("Listen for test event") n8n uses
   `/webhook-test/soc-critical-alert` instead; set `N8N_WEBHOOK_URL` accordingly if you use that.

## 3. Enable e-mail (optional)

The `Send Email` node ships **disabled** so the workflow works without SMTP.

1. **Credentials → New → SMTP**: host, port, user, password of your mail provider
   (Gmail: `smtp.gmail.com`, port 465, SSL, an *app password*).
2. Open `Send Email`, select the credential, set `From`/`To`, then right-click → **Enable**.
3. Save and keep the workflow active.

## 4. Configure the SOC

In `.env` (see `.env.example`):

```
N8N_ENABLED=true
N8N_WEBHOOK_URL=http://127.0.0.1:5678/webhook/soc-critical-alert
N8N_MIN_SEVERITY=critical        # or high
N8N_SHARED_SECRET=               # optional: adds X-Sentinel-Signature (HMAC-SHA256 of the body)
```

Restart the SOC, then **Settings → Send test notification**. The result is shown inline and
the execution appears under **Executions** in n8n.

## Payload

```json
{
  "source": "sentinel-soc",
  "alert_id": "ALT-…", "incident_id": "INC-…",
  "threat_category": "Brute-Force Attack", "severity": "critical",
  "source_ip": "127.0.2.66", "timestamp": "2026-11-20T18:21:03+00:00", "risk_score": 88.4,
  "title": "…", "description": "…",
  "incident": { "category": "…", "first_seen": "…", "last_seen": "…", "event_count": 12,
                "event_types": ["repeated_failed_login", "connection_burst"], "targets": {…},
                "explanation": "…", "campaign_id": null },
  "recommended_actions": ["…"],
  "dashboard_url": "http://127.0.0.1:5000/alerts?id=7"
}
```

## Without n8n

`python scripts/mock_n8n.py` starts a stand-in webhook on port 5678 that prints and stores
received payloads (`scripts/mock_n8n_received.jsonl`). The automated end-to-end test uses it.
