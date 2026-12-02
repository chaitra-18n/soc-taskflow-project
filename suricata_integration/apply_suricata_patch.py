"""Adds Suricata (eve.json) support to the Sentinel SOC project.

Run from the PROJECT ROOT (the folder that contains soc_platform/):

    python apply_suricata_patch.py

What it does (each edit is checked first; nothing is changed if an anchor is missing):
  1. copies suricata_eve.py into soc_platform/backend/collectors/
  2. config.py        : adds SURICATA_EVE_FILE
  3. pipeline.py      : adds NET_CAPTURE_MODE=suricata (start, stop, collector info)
  4. network_agent.py : turns Suricata alerts into standard SecurityEvents
  5. correlation_agent.py : adds a rule so Suricata-only incidents get a clear category
  6. .env.example     : documents the new settings
Backups are written next to each file as *.bak_suricata.
"""
import shutil
import sys
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
B = ROOT / "soc_platform" / "backend"

EDITS = [
    # ------------------------------------------------------------ config
    (B / "config.py", "SURICATA_EVE_FILE", [(
        '    NET_IFACE = S.env("NET_IFACE")',
        '    NET_IFACE = S.env("NET_IFACE")',
        None)],
     ('    # Suricata (NET_CAPTURE_MODE=suricata): tail its EVE JSON output\n'
      '    SURICATA_EVE_FILE = S.env("SURICATA_EVE_FILE", "/var/log/suricata/eve.json")\n'),
     "after_line"),
    # ------------------------------------------------------------ pipeline
    (B / "core" / "pipeline.py", "SuricataCollector", [
        ("from ..collectors.network_sniffer import FlowSniffer\n",
         "from ..collectors.network_sniffer import FlowSniffer\nfrom ..collectors.suricata_eve import SuricataCollector\n"),
        ("        self.sniffer: FlowSniffer | None = None\n",
         "        self.sniffer: FlowSniffer | None = None\n        self.suricata: SuricataCollector | None = None\n"),
        ('        mode = (C.NET_CAPTURE_MODE or "auto").lower()\n',
         '        mode = (C.NET_CAPTURE_MODE or "auto").lower()\n'
         '        if mode == "suricata":\n'
         '            self.suricata = SuricataCollector(self, C.SURICATA_EVE_FILE, C.NET_TARGET_HOST, C.NET_EXCLUDE_PORTS,\n'
         '                                              from_start=C.TAIL_FROM_START)\n'
         '            self.suricata.start()\n'
         '            self.capture_mode = "suricata"\n'
         '            self.capture_note = f"Suricata eve.json: {C.SURICATA_EVE_FILE}"\n'),
        ("        if self.sniffer:\n            self.sniffer.stop()\n",
         "        if self.sniffer:\n            self.sniffer.stop()\n        if self.suricata:\n            self.suricata.stop()\n"),
        ("    def collectors_info(self) -> dict:\n",
         "    def collectors_info(self) -> dict:\n"
         "        if self.suricata:\n"
         '            return {"capture_mode": self.capture_mode, "capture_note": self.capture_note,\n'
         '                    "app_collector": self.app_tailer.info() if self.app_tailer else None,\n'
         '                    "network_collector": self.suricata.info(), "counters": dict(self.counters)}\n'),
    ], None, "replace"),
    # ------------------------------------------------------------ network agent
    (B / "agents" / "network_agent.py", "suricata_alert", [
        ("        self.service_ports = {C.NET_TARGET_PORT}\n",
         "        self.service_ports = {C.NET_TARGET_PORT}\n        self._suri_seen: dict = {}\n"),
        ('    def handle(self, message: dict) -> None:\n        for rec in message["records"]:\n            self.analyse(rec)\n',
         '    def handle(self, message: dict) -> None:\n'
         '        for rec in message.get("records", []):\n'
         '            self.analyse(rec)\n'
         '        for alert in message.get("suricata_alerts", []):\n'
         '            self.suricata_alert(alert)\n'
         '\n'
         '    def suricata_alert(self, a: dict) -> None:\n'
         '        """A Suricata IDS signature match becomes a standard SecurityEvent (one per source+signature per window)."""\n'
         '        key = (a["src_ip"], a.get("signature_id"))\n'
         '        last = self._suri_seen.get(key)\n'
         '        if last is not None and a["ts"] - last < C.NET_WINDOW:\n'
         '            return\n'
         '        if len(self._suri_seen) > 5000:\n'
         '            self._suri_seen.clear()\n'
         '        self._suri_seen[key] = a["ts"]\n'
         '        sev = {1: "high", 2: "medium"}.get(a.get("severity"), "low")\n'
         '        score = {"high": 0.8, "medium": 0.55, "low": 0.3}[sev]\n'
         '        ev = SecurityEventData(\n'
         '            source_type="network", agent=self.name_key, source_ip=a["src_ip"], category="suricata_alert",\n'
         '            description=f"Suricata signature: {a[\'signature\']}", severity=sev, ts=a["ts"], detection_method="rule",\n'
         '            threat_score=score, evidence={\n'
         '                "engine": "suricata", "signature": a["signature"], "signature_id": a.get("signature_id"),\n'
         '                "signature_category": a.get("signature_category"), "dest_ip": a.get("dest_ip"),\n'
         '                "dest_port": a.get("dest_port"), "proto": a.get("proto"), "action": a.get("action"),\n'
         '                "suricata_severity": a.get("severity"), "window_seconds": C.NET_WINDOW, "threshold": 1,\n'
         '                "capture_source": "suricata"}, origin="live")\n'
         '        persist_event(ev)\n'
         '        self.send({"type": "security_event", "event": ev})\n'
         '        broadcaster.emit("security_event", ev.to_dict())\n'),
    ], None, "replace"),
    # ------------------------------------------------------------ correlation agent
    (B / "agents" / "correlation_agent.py", "suricata_ids", [
        ('    ("ml_anomaly", lambda t, s: any(x.startswith("ml_") for x in t)',
         '    ("suricata_ids", lambda t, s: "suricata_alert" in t, "IDS Signature Match (Suricata)", "medium",\n'
         '     "Suricata matched an intrusion-detection signature for this source"),\n'
         '    ("ml_anomaly", lambda t, s: any(x.startswith("ml_") for x in t)'),
    ], None, "replace"),
]

ENV_NOTE = """
# --- Suricata (optional) -------------------------------------------------
# NET_CAPTURE_MODE=suricata                      # use Suricata's eve.json instead of the Scapy sniffer
# SURICATA_EVE_FILE=/home/you/major/suricata_logs/eve.json
# SOC_TAIL_FROM_START=true                       # only when replaying a pcap with: suricata -r file.pcap
"""


def fail(msg):
    print("\nSTOPPED:", msg)
    print("No further changes were made. See SURICATA_SETUP.md, section 'Manual edits', to apply the changes by hand.")
    sys.exit(1)


def main():
    if not B.exists():
        fail("run this script from the project root (the folder that contains soc_platform/).")
    src = HERE / "suricata_eve.py"
    if not src.exists():
        fail("suricata_eve.py must be next to this script.")

    # ---- dry run: check every anchor first
    plans = []
    for path, marker, edits, extra, kind in EDITS:
        if not path.exists():
            fail(f"{path} not found - your project layout differs from the expected one.")
        text = path.read_text(encoding="utf-8")
        if marker in text:
            print(f"[skip] {path.relative_to(ROOT)} already patched")
            continue
        new = text
        if kind == "after_line":
            anchor = edits[0][0]
            idx = new.find(anchor)
            if idx < 0:
                fail(f"anchor not found in {path.relative_to(ROOT)}: {anchor!r}")
            eol = new.index("\n", idx) + 1
            new = new[:eol] + extra + new[eol:]
        else:
            for old, repl in edits:
                if new.count(old) != 1:
                    fail(f"anchor not found exactly once in {path.relative_to(ROOT)}:\n{old!r}")
                new = new.replace(old, repl)
        plans.append((path, text, new))

    # ---- apply
    dest = B / "collectors" / "suricata_eve.py"
    shutil.copy2(src, dest)
    print("[ok]   copied", dest.relative_to(ROOT))
    for path, old, new in plans:
        shutil.copy2(path, path.with_suffix(path.suffix + ".bak_suricata"))
        path.write_text(new, encoding="utf-8")
        print("[ok]   patched", path.relative_to(ROOT))
    env = ROOT / ".env.example"
    if env.exists() and "SURICATA_EVE_FILE" not in env.read_text(encoding="utf-8"):
        with env.open("a", encoding="utf-8") as f:
            f.write(ENV_NOTE)
        print("[ok]   documented settings in .env.example")
    print("\nDone. Next: set NET_CAPTURE_MODE=suricata and SURICATA_EVE_FILE=... in your .env, then restart the SOC.")


if __name__ == "__main__":
    main()
