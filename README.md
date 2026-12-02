# AI-Driven Multi-Agent System for Real-Time Cyber Threat Detection Using Log Correlation

Two separate systems that run on one laptop:

- **TaskFlow** (`target_app/`, port 5001): a working team task app with registration, login, sessions, dashboard, profile, tasks/search API, support form and an admin area. It writes structured security logs and produces real network traffic. It also offers a **post-quantum login** (ML-KEM-768 + ML-DSA-65).
- **Sentinel SOC** (`soc_platform/`, port 5000): a monitoring platform. It collects TaskFlow's application logs and network traffic (through **Suricata**) and runs them through five independent agents (Network, Application, Correlation, Threat Detection, Alert & Response). It correlates events into incidents, scores them with Random Forest + Isolation Forest, raises de-duplicated alerts, notifies n8n, streams everything to a real-time dashboard and generates **PDF analytics reports**.

```
TaskFlow activity -> log + packet collection (Suricata) -> preprocessing -> Network / Application Agents
-> security events -> Correlation Agent -> Threat Detection Agent (ML) -> Alert & Response Agent
-> Socket.IO -> dashboard (+ n8n, + PDF reports)
```

Docs: [Architecture](docs/ARCHITECTURE.md) · [Database](docs/DATABASE.md) · [Testing](docs/TESTING.md) · [Test report](docs/TEST_REPORT.md) · [n8n](n8n/N8N_SETUP.md)

## Highlights

| Area | What it does |
|---|---|
| Multi-agent detection | Network, Application, Correlation, Threat Detection and Alert & Response agents work together on every event |
| Log correlation | Application and network evidence from the same source are joined into one incident; evidence from both layers raises the severity |
| Suricata IDS | Suricata is the network sensor; its `eve.json` output becomes network records and signature alerts |
| Machine learning | Random Forest (attack class) + Isolation Forest (anomaly), shown separately from rule results |
| Attacks detected | Brute force, credential stuffing, web attacks (SQLi, XSS, traversal), port scan, DoS/flood, endpoint enumeration, **CSRF, privilege escalation, man-in-the-middle (suspected)** |
| Post-quantum login | ML-KEM-768 key exchange, ML-DSA-65 signatures, AES-256-GCM, with replay and tamper protection |
| Analytics report | Downloadable PDF for any date range, from the Analytics page |
| Alerts and response | De-duplicated alerts, n8n notifications, admin-approved IP blocking |

## 1. Quick start

### Windows
Double-click `RUN_ME.bat`. It creates `.venv`, installs the requirements, sets up both databases and opens TaskFlow, a mock n8n and the SOC. Python 3.10+ is required.

### Linux / WSL (Ubuntu)
```bash
cd major
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -U cryptography reportlab     # PQC login and PDF reports
cp .env.example .env                      # optional: set passwords/thresholds
python scripts/init_db.py                 # creates both databases and accounts
```
Node.js 18+ is only needed to rebuild the UIs; prebuilt `frontend/dist` folders are included.

### Run
```bash
# Terminal 1: target app           http://127.0.0.1:5001
python -m target_app.backend.app
# Terminal 2: SOC platform         http://127.0.0.1:5000
python -m soc_platform.backend.app
# Terminal 3 (optional): n8n, or the bundled stand-in
python scripts/mock_n8n.py
```

Sign in:
- **SOC:** `admin` / `analyst`, with the passwords in `soc_platform/instance/initial_credentials.txt` (or those set in `.env`). Admin can pause agents, approve IP blocks, retrain models and test n8n. Analyst can view, acknowledge and resolve.
- **TaskFlow:** register a new user, or use `admin` with the password in `target_app/instance/initial_admin_credentials.txt`.

## 2. Network capture

Suricata is the network sensor. It inspects packets and flows and detects attack signatures, and the SOC reads its `eve.json` output (`NET_CAPTURE_MODE=suricata`).

### Using Suricata
Suricata is used as it is and is not modified. A collector reads its `eve.json`, and the agents turn flows and alerts into events.

1. Install Suricata and its rules (`suricata-update`). Add the demo rules in `suricata_integration/` (names start with `LOCAL`).
2. Run it on the loopback interface, writing logs into the project:
   ```bash
   sudo suricata -i lo -k none -l ~/major/suricata_logs
   ```
3. In `.env`:
   ```
   NET_CAPTURE_MODE=suricata
   SURICATA_EVE_FILE=/home/<you>/major/suricata_logs/eve.json
   ```
4. Make the log readable and restart the SOC:
   ```bash
   sudo chmod a+r ~/major/suricata_logs/eve.json
   python -m soc_platform.backend.app
   ```

Suricata alerts appear as `suricata_alert` events and as the incident type **IDS Signature Match (Suricata)**. When the application also saw the attack, the incident carries evidence from both layers. Details: `suricata_integration/`.

## 3. Demo in five minutes

```bash
python -m attack_sim.normal_users --users 4 --duration 120 &        # benign background traffic
python -m attack_sim.brute_force  --source-ip 127.0.2.66 --username admin --attempts 40 --rate 8
python -m attack_sim.port_scan    --source-ip 127.0.2.88 --ports 1-600
python -m attack_sim.web_attacks  --source-ip 127.0.2.77 --requests 32
python -m attack_sim.conn_burst   --source-ip 127.0.2.99 --connections 300 --seconds 8
```

Watch them appear live under **Overview, Correlation, Threat Detection and Alerts**. Open an alert, acknowledge it, approve an IP block (the attacker then gets HTTP 403 from TaskFlow) and resolve it with a note. **Log Upload** analyses the files in `datasets/samples/` through the same agents.

### Additional attacks (rule-based)
```bash
python -m attack_sim.new_attacks csrf       # requests with a forged CSRF token
python -m attack_sim.new_attacks privesc    # a normal user requesting admin pages
python scripts/pqc_login_client.py --username admin --password demo --simulate-mitm
```

| Attack | How it is detected | Incident name |
|---|---|---|
| CSRF | Repeated requests with a missing or invalid token | CSRF Attempt |
| Privilege escalation | A normal user repeatedly refused on admin functions | Privilege Escalation Attempt |
| Man-in-the-middle | The PQC client rejects a changed server key and reports it | Man-in-the-Middle (suspected) |

These three are detected by rules. The man-in-the-middle demo is a simulation: the client is made to expect a different server key, to show how it reacts.

## 4. Post-quantum login

TaskFlow offers a login whose credentials are protected with NIST post-quantum algorithms:

- **ML-KEM-768** (FIPS 203) key exchange
- **ML-DSA-65** (FIPS 204) signatures on the server key and on every reply
- **AES-256-GCM** encryption of the credentials, key derived with HKDF-SHA256

Flow: the client fetches the server's signed ML-KEM key (`GET /api/auth/pqc/key`), verifies the signature against a pinned server identity, encrypts the username and password, and posts them (`POST /api/auth/pqc/login`). The server decrypts, checks time and replay, then runs the normal login code (lockout, logging, sessions), so the SOC sees every attempt. The server signs its reply, and the client verifies it.

```bash
python scripts/pqc_login_client.py --username admin                          # PQC login
python scripts/pqc_login_client.py --username admin --mode classic           # normal login, for comparison
python scripts/pqc_login_client.py --username admin --password wrong --repeat 8   # PQC brute force, still seen by the SOC
python -m pytest tests/test_pqc.py -q                                        # protocol tests
```

Settings: `PQC_ENABLED`, `PQC_KEM_ROTATE_SECONDS`, `PQC_MAX_SKEW_SECONDS`. Code: `target_app/backend/pqc.py`; guide: `pqc_integration/PQC_SETUP.md`.

## 5. Analytics reports

Open the SOC **Analytics** page, choose a **From** and **To** date in the *Generate report* bar and click **Download PDF**. The report contains a summary, severity and attack-type charts, activity by hour and day, top source IPs, the top 5 incidents with explanations, detection sources (including Suricata), alert handling, recommended next steps, PQC login counts and ML quality. CSV files are written alongside when run from the command line.

```bash
python soc_report.py                                   # everything
python soc_report.py --from 2026-12-01 --to 2026-12-02 # a date range
```

The report page is also available at `http://localhost:5000/reports` (sign-in required). The installers are kept in `report_page/`.

## 6. Machine learning

- **Models:** `soc_platform/ml_models/` (`random_forest.joblib`, `isolation_forest.joblib`, `model_metadata.json`, `metrics.json`), also listed in the `ml_models` table.
- **Features:** 20 per-source behaviour features over a 60 s window (`soc_platform/backend/ml/features.py`), used identically for training and inference.
- **Training data:** `datasets/training_features.csv`, labelled windows from simulation runs captured live by the SOC.
- **Retrain:**
  ```bash
  python -m attack_sim.generate_training_data --minutes 8 --ip-block 5   # SOC + TaskFlow must be running
  python scripts/train_models.py --build-dataset
  ```
  or use *Settings, Retrain models*.

Note: the data is application-generated lab traffic, split by simulation session for evaluation. Rule-based and ML results are always shown separately (Rule, ML, Rule + ML). The newer attacks (CSRF, privilege escalation, man-in-the-middle) are rule-based and not part of the ML classes.

## 7. Testing

```bash
python -m pytest -q tests/test_target_app.py tests/test_soc_pipeline.py tests/test_pqc.py
python tests/e2e_scenarios.py --soc-password <SOC admin password> --block 3
```

See `docs/TESTING.md` for the required scenarios and expected output, and `docs/TEST_REPORT.md` for the latest results.

## 8. Project structure

```
major/
├── config/                         shared ports, paths and internal key (settings.py)
├── target_app/                     COMPONENT 1: TaskFlow
│   ├── backend/                    app.py · security.py · event_log.py · pqc.py · routes/{auth,app_routes}.py
│   └── frontend/                   React + Vite (dist/ prebuilt)
├── soc_platform/                   COMPONENT 2: Sentinel SOC
│   ├── backend/
│   │   ├── core/                   events · bus (agent runtime) · pipeline
│   │   ├── collectors/             log_tailer · suricata_eve (Suricata)
│   │   ├── preprocessing/          normalizer · upload_parser · signatures
│   │   ├── agents/                 network · application · correlation · threat · alert
│   │   ├── ml/                     features · model_store · build_dataset · train
│   │   ├── integrations/           n8n outbox + notifier
│   │   └── database/ · api/        models · auth · routes · reports
│   ├── frontend/                   React + Chart.js (dist/ prebuilt)
│   └── ml_models/                  trained models + metrics
├── attack_sim/                     lab simulators: benign users, brute force, port scan, web attacks, CSRF, privilege escalation
├── attack_pack/                    installer for the CSRF, privilege-escalation and man-in-the-middle detection
├── suricata_integration/           Suricata setup, rules and patch
├── pqc_integration/                post-quantum login guide, tests and installer
├── report_page/                    analytics report page installer
├── datasets/                       training_features.csv · samples/
├── n8n/                            critical_alert_workflow.json · N8N_SETUP.md
├── tests/                          unit tests · e2e_scenarios.py
├── scripts/                        init_db · mock_n8n · make_samples · pqc_login_client · ...
├── docs/                           ARCHITECTURE · DATABASE · TESTING · TEST_REPORT
├── soc_report.py                   PDF analytics report generator
├── RUN_ME.bat · run_*.bat          Windows one-click start, demos and tests
├── requirements.txt
├── .env.example                    settings template (copy to .env)
└── .gitignore
```

Created locally and not part of the repository: `.venv/`, `.env`, `suricata_logs/`, `reports/`, instance folders (databases, keys, first-run passwords) and zip files.

## 9. Scope and notes

- Everything runs on **one laptop** with simulated attackers (loopback aliases `127.x.y.z`); the capture interface is configurable for a LAN or VM setup (`NET_IFACE`, `TARGET_HOST`).
- Suricata is the network sensor; it runs on Linux/WSL.
- The PQC login is an **application-level demonstration** of the NIST algorithms. In production, post-quantum protection is normally added in TLS. The browser login page is the standard one; the PQC login is shown through the command-line client.
- Flask/Werkzeug development servers are used for the demo. Use waitress/gunicorn behind HTTPS for anything else, and set `*_COOKIE_SECURE=true`.
- n8n notifications are set up with `n8n/N8N_SETUP.md`; the bundled mock webhook is used by the automated tests.

## 10. Safety and ethics

Simulators only run against loopback/private targets that you own. The SOC never blocks anything on its own: blocking is an application-layer denylist applied only after an administrator approves it. Logs never contain passwords, tokens, cookies or CSRF values. Secrets, databases and generated keys are excluded from the repository (`.gitignore`).
