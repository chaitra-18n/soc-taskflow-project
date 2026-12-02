# Architecture

> Phase-1 note: the project brief names an uploaded PPT as the primary reference. It was not
> available when this was built, so the architecture follows the written brief. Check it against
> the PPT and adjust names and diagrams if they differ.

## Components

```
┌──────────────────────────── Component 1: TaskFlow (target web app, :5001) ────────────────────────────┐
│ React SPA ─► Flask API: auth · sessions · profile · tasks · search · support form · admin (RBAC)      │
│   security: scrypt hashing · CSRF · lockout · input validation · signature checks · CSP headers       │
│   outputs: logs/app_events.jsonl (structured security log)  ·  logs/net_telemetry.jsonl (fallback)    │
│   inputs:  /api/internal/blocklist  (only after a SOC administrator approves it)                      │
└──────────────────────────────────────────────────────────────────────────────────────────────────────┘
        │ JSONL tail                    │ packets on the wire (loopback / LAN)
        ▼                               ▼
┌──────────────────────────── Component 2: Sentinel SOC (:5000) ────────────────────────────────────────┐
│ Collectors:  JsonlTailer(app log) · FlowSniffer(Scapy, TCP/UDP/ICMP → flows) | Telemetry fallback ·   │
│              Upload parser (CSV / JSON / JSONL / TXT access & firewall logs)                           │
│ Preprocessing: normalise + validate + label traffic live/simulated → app_logs / network_logs           │
│                                                                                                        │
│  Network Agent ─┐                                                                                      │
│                 ├─► Correlation Agent ─► Threat Detection Agent (RF + IF) ─► Alert & Response Agent    │
│  Application ───┘          ▲                 │ ML-only sweep                    │ n8n outbox → n8n     │
│  Agent                     └─────────────────┘                                  │ approved responses   │
│                                                                                                        │
│ Flask REST API + Flask-SocketIO push ─► React SOC dashboard (Chart.js)                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

* **Separate processes, separate databases.** The target app has no SOC code. The only coupling is
  the log file it writes, the packets it sends and receives, and an authenticated internal endpoint
  for approved blocks.
* **Agents** are independent threads. Each has its own queue, heartbeat, error isolation and
  persisted processing history (`core/bus.py`). They exchange only messages that carry real event
  data.

## Event flow (real-time)

1. A user or attacker hits TaskFlow → `event_log.log_event()` appends a JSON line (passwords, tokens
   and cookies are redacted).
2. `JsonlTailer` reads new lines (offset persisted) → `Pipeline.ingest_app()` normalises them, stores
   rows in `app_logs` and submits the batch to the **Application Agent**.
3. `FlowSniffer` reassembles packets into connections (completed / rejected / reset / half-open) →
   `Pipeline.ingest_net()` → `network_logs` → **Network Agent**.
4. Detectors keep per-source **event-time** sliding windows. They emit a standardised `SecurityEvent`
   (`core/events.py`) only when a metric crosses into a higher level, so 1,000 scan packets produce
   2–3 events, not 1,000.
5. The **Correlation Agent** joins events by `(origin, source IP)` within `CORRELATION_WINDOW` into
   one incident. It classifies the incident with ordered rules over the set of evidence types, and
   raises severity when both network and application evidence exist. It links ≥ 3 sources with the
   same pattern into a campaign.
6. The **Threat Detection Agent** extracts a 20-feature behaviour vector for the source
   (`ml/features.py`, the same code used for training) and runs:
   * Random Forest → class (benign, brute_force, port_scan, web_attack, dos_flood) and probabilities,
     plus exact per-feature contributions along each tree path
   * Isolation Forest (fitted on benign windows only) → anomaly score, normalised against the benign
     training distribution

   `risk = 100·(0.4·rule_weight + 0.4·P(malicious) + 0.2·anomaly)`. Rule evidence and ML output are
   stored in separate fields (`rule_category`, `ml_class`, `detection_method`).
   Every 15 s it also sweeps active sources that have **no** incident. A model-flagged source becomes
   an `ml_*` security event: a detection no rule produced.
7. The **Alert & Response Agent** creates **one alert per incident** (later detections update it),
   queues n8n notifications for critical alerts, and proposes playbook actions. Blocking an IP needs
   explicit administrator approval (`POST /api/alerts/<id>/respond` with `confirm=true`).
8. Every stage emits a Socket.IO event. The dashboard re-queries the affected API, so every number
   on screen comes from the database.

## Live vs simulated vs uploaded data

| Field | Values | Meaning |
|---|---|---|
| `network_logs.capture_source` | `scapy`, `telemetry`, `upload` | how the record was collected |
| `meta.traffic_class` | `live`, `simulated` | `simulated` = generated by `attack_sim/` (registered sim session) |
| `origin` (all tables) | `live`, `upload:<id>` | uploaded logs are analysed in isolation from live traffic |

## Network capture modes

| Mode | When | Sees |
|---|---|---|
| `scapy` | admin/root + libpcap/Npcap | full TCP state: scans, refused and half-open connections, bursts |
| `telemetry` (degraded) | capture not possible | only completed HTTP requests at the server socket; port scans and SYN activity are **not** observable, and the dashboard says so |

## Security design (target app)

scrypt password hashing · server-side sessions (random sid; only its SHA-256 is stored; idle and
absolute timeouts; revocation; all other sessions revoked on password change) · CSRF double-submit
token · RBAC (`user`/`admin`) · IDOR checks that return 404 and log the attempt · input validation
with field-level errors · ORM-parameterised queries · attack-signature inspection (high-severity hits
rejected with 400) · account lockout · CSP/X-Frame-Options/nosniff headers · generic auth errors
plus a timing-equalised check for unknown users · structured logs with recursive credential
redaction.
