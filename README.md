# AI-Driven Multi-Agent System for Real-Time Cyber Threat Detection Using Log Correlation

Two separate systems that run on one laptop:

* **TaskFlow** (`target_app/`, port 5001): a working team task app with registration, login and
  logout, sessions, dashboard, profile, tasks/search API, support form and an admin area. It writes
  structured security logs and produces real network traffic.
* **Sentinel SOC** (`soc_platform/`, port 5000): a monitoring platform. It collects TaskFlow's
  application logs and network traffic and runs them through **five independent agents** (Network,
  Application, Correlation, Threat Detection, Alert & Response). It correlates events into
  incidents, scores them with **Random Forest + Isolation Forest**, raises de-duplicated alerts,
  notifies **n8n** and streams everything to a real-time **SOC dashboard**.

```
TaskFlow activity → log + packet collection → preprocessing → Network / Application Agents
→ security events → Correlation Agent → Threat Detection Agent (ML) → Alert & Response Agent
→ Socket.IO → dashboard (+ n8n)
```

Docs: [Architecture](docs/ARCHITECTURE.md) · [Database](docs/DATABASE.md) ·
[Testing & scenarios](docs/TESTING.md) · [Test report](docs/TEST_REPORT.md) · [n8n](n8n/N8N_SETUP.md)

---

## 0. Windows one-click start

Double-click **`RUN_ME.bat`**. It creates `.venv`, installs the requirements, sets up both
databases and opens three windows (TaskFlow, mock n8n, and the SOC, which asks for Administrator
rights for packet capture). It then opens both apps in your browser and prints the sign-in details.
After that, **`run_demo_attacks.bat`** generates benign and attack traffic, and **`run_tests.bat`**
runs the unit tests. Only Python 3.10+ is required; Npcap is optional, and without it the SOC runs
in telemetry mode.

## 1. Installation

Requirements: **Python 3.10+**. Node.js 18+ is only needed to rebuild the UIs; prebuilt
`frontend/dist` folders are included.

```bash
cd major
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env      # (Linux/macOS: cp) optional: set passwords/thresholds
python scripts/init_db.py   # creates both databases + accounts, prints where credentials are
```

### Live network capture (recommended)

| OS | Do this |
|---|---|
| **Windows** | Install **Npcap** (https://npcap.com) with **"Support loopback traffic"** ticked. Start the SOC from a terminal opened **as Administrator**. The loopback adapter `\Device\NPF_Loopback` is selected automatically for 127.0.0.1. |
| Linux | `sudo` (or `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python))`); `apt install libpcap0.8` for kernel-side BPF filtering |
| macOS | `sudo`; add loopback aliases for simulator IPs: `sudo ifconfig lo0 alias 127.0.2.66 up` |

If capture is not possible, the SOC switches automatically to **telemetry mode** and shows a
DEGRADED banner. In that mode it uses connection data written by TaskFlow's server socket, so port
scans and half-open connections are not visible. Set the mode with `NET_CAPTURE_MODE`.

## 2. Running

```bash
# Terminal 1 — target app
python -m target_app.backend.app              # http://127.0.0.1:5001
# Terminal 2 — SOC platform (Administrator / sudo for live capture)
python -m soc_platform.backend.app            # http://127.0.0.1:5000
# Terminal 3 (optional) — n8n, or the bundled stand-in
python scripts/mock_n8n.py                    # or: npx n8n  (see n8n/N8N_SETUP.md)
```

Or start everything at once: `python scripts/run_all.py --mock-n8n`.

Sign in:

* **SOC:** `admin` / `analyst`, with the passwords in `soc_platform/instance/initial_credentials.txt`
  (or the ones you set in `.env`). `admin` can pause agents, approve IP blocks, retrain models and
  test n8n. `analyst` can view, acknowledge and resolve.
* **TaskFlow:** register a new user, or use `admin` with the password in
  `target_app/instance/initial_admin_credentials.txt`.

## 3. Demo in five minutes

```bash
python -m attack_sim.normal_users --users 4 --duration 120 &        # benign background traffic
python -m attack_sim.brute_force  --source-ip 127.0.2.66 --username admin --attempts 40 --rate 8
python -m attack_sim.port_scan    --source-ip 127.0.2.88 --ports 1-600
python -m attack_sim.web_attacks  --source-ip 127.0.2.77 --requests 32
python -m attack_sim.conn_burst   --source-ip 127.0.2.99 --connections 300 --seconds 8
```

Watch them appear live under **Overview → Correlation → Threat Detection → Alerts**. Open an
alert, acknowledge it, approve an IP block (the attacker then gets HTTP 403 from TaskFlow) and
resolve it with a note. **Log Upload** analyses the files in `datasets/samples/` offline through the
same agents.

## 4. Machine learning

* Models: `soc_platform/ml_models/` (`random_forest.joblib`, `isolation_forest.joblib`,
  `model_metadata.json`, `metrics.json`). They are trained and included, and also listed in the
  `ml_models` table.
* Features: 20 per-source behaviour features over a 60 s window (`soc_platform/backend/ml/features.py`).
  The same function is used for training and inference.
* Training data: `datasets/training_features.csv`, labelled windows from simulation runs captured
  live by the SOC.
* Retrain:

  ```bash
  python -m attack_sim.generate_training_data --minutes 8 --ip-block 5   # SOC + TaskFlow must be running
  python scripts/train_models.py --build-dataset
  ```

  You can also use **Settings → Retrain models**.
* **Honesty note:** the data is application-generated lab traffic. Held-out metrics (split by
  simulation session) measure how separable the simulated behaviours are. They are **not**
  real-world performance. Rule-based and ML results are always shown separately (`Rule`, `ML`,
  `Rule + ML`).

## 5. Testing

```bash
python -m pytest -q tests/test_target_app.py tests/test_soc_pipeline.py      # unit tests
python tests/e2e_scenarios.py --soc-password <SOC admin password> --block 3   # full scenarios against running apps
```

See [docs/TESTING.md](docs/TESTING.md) for the ten required scenarios, the expected output of each,
and the sample data. Latest results: [docs/TEST_REPORT.md](docs/TEST_REPORT.md).

## 6. Project structure

```
major/
├── config/settings.py              shared ports/paths/internal key
├── target_app/                     COMPONENT 1 — TaskFlow
│   ├── backend/ app.py · config.py · models.py · security.py · event_log.py · routes/{auth,app_routes}.py
│   ├── frontend/ (React + Vite; dist/ prebuilt)
│   └── logs/ app_events.jsonl · net_telemetry.jsonl
├── soc_platform/                   COMPONENT 2 — Sentinel SOC
│   ├── backend/
│   │   ├── app.py                  Flask + Socket.IO, starts the pipeline
│   │   ├── core/                   events.py (schema) · bus.py (agent runtime) · pipeline.py
│   │   ├── collectors/             log_tailer.py · network_sniffer.py (Scapy flows)
│   │   ├── preprocessing/          normalizer.py · upload_parser.py · signatures.py
│   │   ├── agents/                 network · application · correlation · threat · alert
│   │   ├── ml/                     features.py · model_store.py · build_dataset.py · train.py
│   │   ├── integrations/n8n.py     outbox + notifier
│   │   ├── database/               models.py · db.py
│   │   └── api/                    auth.py · routes.py
│   ├── frontend/ (React + Chart.js + Socket.IO; dist/ prebuilt)
│   └── ml_models/                  trained models + metrics
├── attack_sim/                     lab traffic simulators (benign users + attacks), training-data generator
├── datasets/                       training_features.csv · samples/
├── n8n/                            critical_alert_workflow.json · N8N_SETUP.md
├── tests/                          unit tests · e2e_scenarios.py
├── scripts/                        init_db · run_all · train_models · make_samples · mock_n8n
└── docs/                           ARCHITECTURE · DATABASE · TESTING · TEST_REPORT
```

## 7. Known limitations (measured, not hypothetical)

| Area | Limitation | Mitigation in the build |
|---|---|---|
| ML evaluation | Lab data is easy to separate: RF held-out accuracy is 99.4% and macro-F1 99.6%. 4 of 435 benign windows (users who mistyped passwords) were classed as brute force. Isolation Forest ROC-AUC is 0.907. | Split by simulation session, labelled *lab data* everywhere. Byte/duration features were removed because they fingerprinted the simulator tool instead of the behaviour. |
| Uploaded logs | Files without network flows or per-request lines fall outside the training distribution. Example: the synthetic credential-stuffing JSON gets an ML label of `port_scan` at 43%. | The rule category stays authoritative. The Threat page flags `differs` whenever the ML class and the rule category disagree. |
| Packet capture | Python/Scapy drops packets at roughly 1–2k packets/s (a 600-port scan at 5 ms spacing captured 473–600 flows before the check ran) | Detection thresholds are well below the drop point. For high-rate links, use a C-based sensor (Zeek/Suricata) feeding the same `network_logs` schema. |
| Single host | Attackers are loopback aliases (127.x.y.z) on one laptop | The capture interface and BPF filter are configurable (`NET_IFACE`, `TARGET_HOST`) for a LAN or VM setup |
| Campaigns | ≥ 3 sources with the same incident category inside the window are linked, which includes back-to-back test runs | Tune `CAMPAIGN_MIN_IPS` / `CORRELATION_WINDOW_SECONDS` |
| Web server | Flask/Werkzeug development servers | Fine for a local demo. Use waitress/gunicorn behind HTTPS for anything else, and set `*_COOKIE_SECURE=true` |
| n8n | The automated tests use the bundled stand-in webhook. The workflow JSON is validated structurally but has not been imported into a live n8n here. | Import it with `n8n/N8N_SETUP.md`, then use **Settings → Send test notification** |

## 8. Safety & ethics

Simulators only run against loopback/private targets that you own. The SOC never blocks anything on
its own; blocking is an application-layer denylist applied only after an administrator approves it.
Logs never contain passwords, tokens, cookies or CSRF values.
