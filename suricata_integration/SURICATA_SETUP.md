# Using Suricata with the Sentinel SOC (WSL2 / Ubuntu)

**Flow:** Suricata watches the network -> writes `eve.json` -> the new collector reads it -> Network Agent -> Correlation -> ML -> Alert -> n8n email.

* Suricata `flow` events become network records, handled by the same Network Agent rules as before (port scan, burst, half-open ...).
* Suricata `alert` events (rule matches) become standard security events and appear in incidents as
  **IDS Signature Match (Suricata)**, or inside Port Scan / Web Application Attack incidents when other evidence exists.
* Your Scapy sniffer is not used in this mode (`NET_CAPTURE_MODE=suricata`). Switch back any time with `NET_CAPTURE_MODE=auto`.

> I tested the converters, the patch and the agent logic on sample data. I could not run Suricata or WSL in my environment,
> so the first live run on your laptop is the real test. Section 12 lists the usual problems.

---
## 1. Open Ubuntu
Start menu -> **Ubuntu**. Check: `python3 --version` (3.10 or newer).

## 2. Copy the project into Linux and set it up
Your Windows D: drive is `/mnt/d`. Running from the Linux home folder is faster and avoids permission problems.
```bash
cp -r /mnt/d/major_updated ~/major        # change the folder name if yours is different
cd ~/major
rm -rf .venv                               # the Windows venv will not work here
sudo apt update
sudo apt install -y python3 python3-venv python3-pip unzip jq
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                       # skip if you already have a .env
python scripts/init_db.py                  # optional: add "rm -f soc_platform/instance/soc.db*" before it for a clean start
```

## 3. Add the Suricata integration
Copy `suricata_integration.zip` from Windows into the project (change YourName):
```bash
cp /mnt/c/Users/YourName/Downloads/suricata_integration.zip ~/major/
cd ~/major && unzip -o suricata_integration.zip -d suricata_integration
python suricata_integration/apply_suricata_patch.py
cp suricata_integration/test_suricata_eve.py tests/
python -m pytest tests/test_suricata_eve.py -q          # should say 7 passed
```
The patch script checks every edit first and changes nothing if your files differ. Backups are saved as `*.bak_suricata`.
If it stops, use the manual edits in section 13.

## 4. Install Suricata
```bash
sudo apt install -y software-properties-common
sudo add-apt-repository ppa:oisf/suricata-stable -y
sudo apt update
sudo apt install -y suricata
suricata -V
sudo suricata-update                       # downloads the rule set
```
(If the PPA fails, `sudo apt install suricata` also works with an older version. See suricata.io for current steps.)

## 5. Demo rules
```bash
sudo mkdir -p /etc/suricata/rules
sudo cp ~/major/suricata_integration/local.rules /etc/suricata/rules/local.rules
sudo nano /etc/suricata/suricata.yaml
```
In the file:
1. Find `rule-files:` and add this line under it (keep the dash and indentation like the other entries):
   `  - /etc/suricata/rules/local.rules`
2. Check `flow` events are on: `grep -n "\- flow" /etc/suricata/suricata.yaml` (a line `- flow` under `eve-log` should exist and not be commented).
3. Optional, for faster demos: find `flow-timeouts:` then `tcp:` and set `new: 10`, `established: 60`, `closed: 5`.
   (Suricata writes a flow event only when the flow ends, so the defaults can delay port-scan evidence by about a minute.)

Test the config:
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -v
```
It should end with "Configuration provided was successfully loaded".

## 6. Start Suricata (Terminal 1, leave it running)
```bash
mkdir -p ~/major/suricata_logs
sudo suricata -c /etc/suricata/suricata.yaml -i lo -k none -l ~/major/suricata_logs
```
`-i lo` watches loopback (where your attacks run), `-k none` stops checksum errors on loopback from hiding packets, `-l` puts the logs in your project.

In another terminal, make the log readable by the SOC:
```bash
sudo chmod a+r ~/major/suricata_logs/eve.json
```

## 7. Point the SOC at it
```bash
echo $HOME           # note the path, for example /home/chaitra
nano ~/major/.env
```
Add (use your real path):
```
NET_CAPTURE_MODE=suricata
SURICATA_EVE_FILE=/home/chaitra/major/suricata_logs/eve.json
```

## 8. Start the project (each in its own terminal: `cd ~/major && source .venv/bin/activate`)
```bash
python -m target_app.backend.app            # Terminal 2: TaskFlow, port 5001
python -m soc_platform.backend.app          # Terminal 3: SOC, port 5000
python scripts/mock_n8n.py                  # Terminal 4: mock n8n (or see section 10 for real email)
```
Open http://localhost:5000 and http://localhost:5001 in your **Windows** browser (WSL2 forwards localhost).
The SOC does not need `sudo` in this mode, because Suricata does the packet capture.
Passwords are in `soc_platform/instance/initial_credentials.txt`.

## 9. Run the attacks and watch
In a new terminal (venv active):
```bash
python -m attack_sim.normal_users --users 3 --duration 60
python -m attack_sim.brute_force --source-ip 127.0.9.66 --username admin --attempts 40 --rate 8
python -m attack_sim.web_attacks --source-ip 127.0.9.77 --requests 32
python -m attack_sim.port_scan --source-ip 127.0.9.88 --ports 1-600
python -m attack_sim.conn_burst --source-ip 127.0.9.99 --connections 300 --seconds 8 --threads 8
```
Watch Suricata itself:
```bash
tail -f ~/major/suricata_logs/fast.log
jq -c 'select(.event_type=="alert") | {src_ip, dest_port, sig: .alert.signature}' ~/major/suricata_logs/eve.json | tail
```
Watch the SOC: Network page (records with capture source **suricata**), Correlation (incidents), Threat Detection, Alerts.
Use a new `--source-ip` for every run.

## 10. Real email (n8n) from WSL
The SOC posts to `127.0.0.1:5678`. Inside WSL that is WSL itself, not Windows. Pick one:

* **A. Run n8n inside WSL (simplest):**
  ```bash
  curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
  sudo apt install -y nodejs
  npx n8n
  ```
  Open http://localhost:5678 and repeat the n8n setup (import `n8n/critical_alert_workflow.json`, SMTP credential, enable Send Email, Publish). n8n keeps its data inside WSL.
* **B. Keep n8n on Windows:** create `C:\Users\YourName\.wslconfig` containing
  ```
  [wsl2]
  networkingMode=mirrored
  ```
  run `wsl --shutdown` in PowerShell and reopen Ubuntu. Then 127.0.0.1 is shared between Windows and WSL. (Needs recent Windows 11 and WSL. Do not run the project on Windows at the same time.)

## 11. Alternative without live capture: replay a pcap
1. On Windows, record the attack traffic with Wireshark (Npcap loopback adapter) and save `attack.pcap`.
2. In WSL: `rm -f ~/major/suricata_logs/*` then `suricata -c /etc/suricata/suricata.yaml -r /mnt/c/path/attack.pcap -k none -l ~/major/suricata_logs`
3. Set `SOC_TAIL_FROM_START=true` in `.env` and start the SOC after that. The events carry the pcap's time stamps, which the SOC handles.
4. Even without the SOC, `eve.json` and `fast.log` show the IDS alerts. That alone is a good demo of Suricata.

## 12. Troubleshooting
| Problem | Fix |
|---|---|
| `eve.json` does not exist | Suricata is not running, or `-l` path is wrong. Check Terminal 1 for errors. |
| SOC shows no Suricata data | `.env` needs `NET_CAPTURE_MODE=suricata` and the exact `SURICATA_EVE_FILE` path; restart the SOC. Also `sudo chmod a+r` on `eve.json`. |
| Old events are not picked up | The tailer starts at the end of the file by default. Set `SOC_TAIL_FROM_START=true` for replays. |
| Port scan appears about a minute late | Flow events are written when flows end. Lower `flow-timeouts` (section 5). |
| `suricata -T` fails on the rule line | Check indentation and the exact path of `local.rules`; run `sudo suricata -T -c /etc/suricata/suricata.yaml -v` and read the error. |
| No web-attack alerts | Make sure `local.rules` is listed under `rule-files`, and run `sudo suricata-update` once. The local rules match plain HTTP URIs, so check `fast.log` first. |
| Too many "SURICATA ..." alerts | Those engine alerts are ignored by the collector already. |
| n8n 404 | Workflow not published (see the n8n steps). |

## 13. Manual edits (only if the patch script stops)
Copy `suricata_eve.py` to `soc_platform/backend/collectors/`, then make these edits:

**soc_platform/backend/config.py**
```diff
@@ -22,6 +22,8 @@
     # auto: try Scapy live capture, fall back to app telemetry | scapy | telemetry | off
     NET_CAPTURE_MODE = S.env("NET_CAPTURE_MODE", "auto")
     NET_IFACE = S.env("NET_IFACE")  # None = auto (loopback on Windows/Linux)
+    # Suricata (NET_CAPTURE_MODE=suricata): tail its EVE JSON output
+    SURICATA_EVE_FILE = S.env("SURICATA_EVE_FILE", "/var/log/suricata/eve.json")
     NET_TARGET_HOST = S.TARGET_HOST
     NET_TARGET_PORT = S.TARGET_PORT
     NET_EXCLUDE_PORTS = [int(p) for p in (S.env("NET_EXCLUDE_PORTS", f"{S.SOC_PORT},5678,5173,5174") or "").split(",") if p.strip()]
```

**soc_platform/backend/core/pipeline.py**
```diff
@@ -22,6 +22,7 @@
 from ..agents.threat_agent import ThreatDetectionAgent
 from ..collectors.log_tailer import JsonlTailer
 from ..collectors.network_sniffer import FlowSniffer
+from ..collectors.suricata_eve import SuricataCollector
 from ..config import SocConfig as C
 from ..database.db import session_scope
 from ..database.models import AppLog, NetworkLog, SimSession
@@ -77,6 +78,7 @@
         self.app_tailer: JsonlTailer | None = None
         self.telemetry_tailer: JsonlTailer | None = None
         self.sniffer: FlowSniffer | None = None
+        self.suricata: SuricataCollector | None = None
         self.capture_mode = "off"
         self.capture_note = ""
         self.counters = {"app_ingested": 0, "net_ingested": 0}
@@ -98,6 +100,12 @@
                                       lambda recs: self.ingest_app(recs, "live"), from_start=C.TAIL_FROM_START)
         self.app_tailer.start()
         mode = (C.NET_CAPTURE_MODE or "auto").lower()
+        if mode == "suricata":
+            self.suricata = SuricataCollector(self, C.SURICATA_EVE_FILE, C.NET_TARGET_HOST, C.NET_EXCLUDE_PORTS,
+                                              from_start=C.TAIL_FROM_START)
+            self.suricata.start()
+            self.capture_mode = "suricata"
+            self.capture_note = f"Suricata eve.json: {C.SURICATA_EVE_FILE}"
         if mode in ("auto", "scapy"):
             self.sniffer = FlowSniffer(lambda recs: self.ingest_net(recs, "live", "scapy"), C.NET_TARGET_HOST,
                                        C.NET_EXCLUDE_PORTS, C.NET_IFACE)
@@ -127,6 +135,8 @@
                 t.stop()
         if self.sniffer:
             self.sniffer.stop()
+        if self.suricata:
+            self.suricata.stop()
 
     # ------------------------------------------------------------ ingestion
     def _label(self, ip: str, ts: float, meta: dict):
@@ -182,6 +192,10 @@
         self.threat_agent.submit({"type": "sweep_origin", "origin": origin, "sources": sources})
 
     def collectors_info(self) -> dict:
+        if self.suricata:
+            return {"capture_mode": self.capture_mode, "capture_note": self.capture_note,
+                    "app_collector": self.app_tailer.info() if self.app_tailer else None,
+                    "network_collector": self.suricata.info(), "counters": dict(self.counters)}
         net = self.sniffer.info() if self.sniffer and self.capture_mode == "scapy" else (
             {"mode": "telemetry", **self.telemetry_tailer.info()} if self.telemetry_tailer else {"mode": self.capture_mode})
         if self.sniffer and self.capture_mode != "scapy":
```

**soc_platform/backend/agents/network_agent.py**
```diff
@@ -34,10 +34,37 @@
         self.windows: dict[tuple, Window] = defaultdict(lambda: Window(C.NET_WINDOW))
         self.gate = LevelGate()
         self.service_ports = {C.NET_TARGET_PORT}
+        self._suri_seen: dict = {}
 
     def handle(self, message: dict) -> None:
-        for rec in message["records"]:
+        for rec in message.get("records", []):
             self.analyse(rec)
+        for alert in message.get("suricata_alerts", []):
+            self.suricata_alert(alert)
+
+    def suricata_alert(self, a: dict) -> None:
+        """A Suricata IDS signature match becomes a standard SecurityEvent (one per source+signature per window)."""
+        key = (a["src_ip"], a.get("signature_id"))
+        last = self._suri_seen.get(key)
+        if last is not None and a["ts"] - last < C.NET_WINDOW:
+            return
+        if len(self._suri_seen) > 5000:
+            self._suri_seen.clear()
+        self._suri_seen[key] = a["ts"]
+        sev = {1: "high", 2: "medium"}.get(a.get("severity"), "low")
+        score = {"high": 0.8, "medium": 0.55, "low": 0.3}[sev]
+        ev = SecurityEventData(
+            source_type="network", agent=self.name_key, source_ip=a["src_ip"], category="suricata_alert",
+            description=f"Suricata signature: {a['signature']}", severity=sev, ts=a["ts"], detection_method="rule",
+            threat_score=score, evidence={
+                "engine": "suricata", "signature": a["signature"], "signature_id": a.get("signature_id"),
+                "signature_category": a.get("signature_category"), "dest_ip": a.get("dest_ip"),
+                "dest_port": a.get("dest_port"), "proto": a.get("proto"), "action": a.get("action"),
+                "suricata_severity": a.get("severity"), "window_seconds": C.NET_WINDOW, "threshold": 1,
+                "capture_source": "suricata"}, origin="live")
+        persist_event(ev)
+        self.send({"type": "security_event", "event": ev})
+        broadcaster.emit("security_event", ev.to_dict())
 
     def analyse(self, r: dict) -> list[SecurityEventData]:
         key = (r["origin"], r["src_ip"])
```

**soc_platform/backend/agents/correlation_agent.py**
```diff
@@ -56,6 +56,8 @@
      "Unauthorized Access Attempts", "medium", "repeated access-control violations"),
     ("ml_brute_force", lambda t, s: "ml_brute_force" in t, "Brute-Force Attack", "medium", "ML classifier flagged brute-force behaviour"),
     ("ml_web_attack", lambda t, s: "ml_web_attack" in t, "Web Application Attack", "medium", "ML classifier flagged web-attack behaviour"),
+    ("suricata_ids", lambda t, s: "suricata_alert" in t, "IDS Signature Match (Suricata)", "medium",
+     "Suricata matched an intrusion-detection signature for this source"),
     ("ml_anomaly", lambda t, s: any(x.startswith("ml_") for x in t), "Anomalous Behaviour (ML)", "low",
      "machine-learning models flagged behaviour that no rule matched"),
 ]
```

**.env** (add):
```
NET_CAPTURE_MODE=suricata
SURICATA_EVE_FILE=/home/YOURNAME/major/suricata_logs/eve.json
```

---
## 14. How to explain it in the viva
* **Suricata** is an open-source network IDS: it inspects packets against signatures and writes JSON logs (`eve.json`).
* Our agents work on **normalised flow records**, so the sensor can be swapped: Scapy (lightweight prototype) or Suricata (production-grade sensor).
* Suricata *flow* events feed the same Network Agent rules; Suricata *alert* events become security events that the Correlation Agent joins with application evidence.
* Limits: Suricata writes a flow when it ends, rules here are a small demo set, and everything was tested on simulated traffic.
