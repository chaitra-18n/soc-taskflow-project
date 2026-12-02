#!/usr/bin/env python3
"""SOC analytics report (PDF + CSV). Run from the project folder:  python soc_report.py
Reads the database in read-only mode."""
import argparse, csv, json, sqlite3, time
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.graphics.shapes import Drawing, Rect, String

ap = argparse.ArgumentParser()
ap.add_argument("--db", default="soc_platform/instance/soc.db")
ap.add_argument("--metrics", default="soc_platform/ml_models/metrics.json")
ap.add_argument("--out", default="reports")
ap.add_argument("--from", dest="start", help="first day, YYYY-MM-DD")
ap.add_argument("--to", dest="end", help="last day (included), YYYY-MM-DD")
a = ap.parse_args()
if not Path(a.db).is_file():
    raise SystemExit(f"Database not found: {a.db}  (run this inside ~/major)")
db = sqlite3.connect(Path(a.db).resolve().as_uri() + "?mode=ro", uri=True)
out = Path(a.out); out.mkdir(parents=True, exist_ok=True)

def day(s):
    try:
        return time.strptime(s, "%Y-%m-%d")
    except ValueError:
        raise SystemExit(f"Bad date: {s} (use YYYY-MM-DD)")

if a.start or a.end:
    lo = time.mktime(day(a.start)) if a.start else 0
    hi = 1e12
    if a.end:
        d = day(a.end)
        hi = time.mktime((d.tm_year, d.tm_mon, d.tm_mday + 1, 0, 0, 0, 0, 0, -1))
    if lo >= hi:
        raise SystemExit("The From date is after the To date")
    # temporary views hide the full tables, so every query below sees only these dates
    for tbl, col in [("app_logs", "ts"), ("network_logs", "ts"), ("security_events", "ts"), ("incidents", "last_seen"),
                     ("alerts", "ts"), ("threat_detections", "ts"), ("notifications", "created_at"),
                     ("response_actions", "created_at")]:
        db.execute(f"create temp view {tbl} as select * from main.{tbl} where {col} >= {lo!r} and {col} < {hi!r}")
ss = getSampleStyleSheet()
story = []

def q(sql):
    return db.execute(sql).fetchall()

def one(sql):
    return q(sql)[0][0] or 0

def when(ts):
    return time.strftime("%d %b %Y %H:%M", time.localtime(ts)) if ts else "-"

def text(s, style="BodyText"):
    story.append(Paragraph(escape(s), ss[style]))

def table(name, title, head, rows, chart=False):
    story.append(Spacer(1, 8)); text(title, "Heading3")
    with open(out / f"{name}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(head)
        # stop spreadsheet programs treating logged text as a formula
        w.writerows([["'" + v if isinstance(v, str) and v[:1] in "=+-@" else v for v in r] for r in rows])
    if not rows:
        text("No records found."); return
    cell = ss["BodyText"]
    data = [head] + [[Paragraph(escape(str("-" if v is None else v)), cell) for v in r] for r in rows]
    first = 210 if len(head) < 5 else 130
    widths = [first] + [(500 - first) / (len(head) - 1)] * (len(head) - 1)
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe5f1")),
                           ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(t)
    if chart:
        top = max(r[1] for r in rows) or 1
        d = Drawing(500, 16 * len(rows) + 6)
        for i, r in enumerate(rows):
            y = 16 * (len(rows) - 1 - i) + 6
            d.add(String(0, y + 2, str(r[0])[:34], fontSize=8))
            w = 260 * r[1] / top
            d.add(Rect(190, y, w, 10, fillColor=colors.HexColor("#4472c4"), strokeColor=None))
            d.add(String(195 + w, y + 2, str(r[1]), fontSize=8))
        story.extend([Spacer(1, 6), d])

text("SOC Analytics Report", "Title")
text(f"Report period: {a.start or 'beginning'} to {a.end or 'today'}.")
first, last = q("select min(ts), max(ts) from security_events")[0]
text(f"Generated {when(time.time())}. Security events from {when(first)} to {when(last)}." if first else
     f"Generated {when(time.time())}. No security events in this period.")
table("summary", "1. Summary", ["Item", "Count"], [[n, one(f"select count(*) from {t}")] for n, t in
      [("Application log records", "app_logs"), ("Network records", "network_logs"), ("Security events", "security_events"),
       ("Incidents", "incidents"), ("Alerts", "alerts")]])
table("data_origin", "Where the events came from", ["Origin", "Events"], q("select origin, count(*) from security_events group by 1 order by 2 desc"))
table("incidents_by_type", "2. Incidents by attack type", ["Attack type", "Incidents"], q("select category, count(*) from incidents group by 1 order by 2 desc"), True)
table("incidents_by_severity", "Incidents by severity", ["Severity", "Incidents"], q("select severity, count(*) from incidents group by 1 order by 2 desc"), True)
table("top_sources", "Top 10 source IPs", ["Source IP", "Events", "Incidents"], q("select source_ip, count(*), count(distinct incident_id) from security_events group by 1 order by 2 desc limit 10"))
table("events_by_day", "Events per day", ["Day", "Events"], q("select date(ts,'unixepoch','localtime'), count(*) from security_events group by 1 order by 1 desc limit 14")[::-1], True)
table("detection_events", "3. What detected the events", ["Source", "Method", "Events"], q("select source_type, detection_method, count(*) from security_events group by 1,2 order by 3 desc"))
table("event_categories", "Event categories (Suricata alerts appear as suricata_alert)", ["Category", "Events"], q("select category, count(*) from security_events group by 1 order by 2 desc limit 15"), True)
table("network_capture", "Network records by capture source", ["Capture source", "Records"], q("select capture_source, count(*) from network_logs group by 1 order by 2 desc"))
table("detection_methods", "Threat detections by method", ["Method", "Detections"], q("select detection_method, count(*) from threat_detections group by 1 order by 2 desc"))
table("alert_status", "4. Alert handling", ["Status", "Alerts"], q("select status, count(*) from alerts group by 1 order by 2 desc"))
table("alert_actions", "Alert actions", ["Item", "Count"], [["Acknowledged", one("select count(*) from alerts where acknowledged_at is not null")],
      ["Resolved", one("select count(*) from alerts where resolved_at is not null")],
      ["Marked false positive", one("select count(*) from alerts where false_positive=1")],
      ["Response actions recorded", one("select count(*) from response_actions")]])
table("notifications", "Notifications", ["Channel", "Status", "Count"], q("select channel, status, count(*) from notifications group by 1,2 order by 1,2"))

story.append(Spacer(1, 8)); text("5. Machine learning results", "Heading2")
try:
    m = json.loads(Path(a.metrics).read_text())
    rf = m["random_forest"]
    text(f"These are offline test results from model training, not measured on the events above. Samples: {m['n_samples']} "
         f"({m['n_train']} train, {m['n_test']} test). Evaluation: {m['evaluation']}.")
    text(f"Random Forest accuracy {rf['accuracy']:.2%}, macro F1 {rf['macro_f1']:.2%}. "
         f"Isolation Forest ROC AUC {m['isolation_forest']['roc_auc_attack_vs_benign']:.3f}.")
    table("ml_per_class", "Per class", ["Class", "Precision", "Recall", "F1", "Test samples"],
          [[k, v["precision"], v["recall"], v["f1-score"], int(v["support"])] for k, v in rf["per_class"].items()])
    cm = rf["confusion_matrix"]
    table("confusion_matrix", "Confusion matrix (rows = actual, columns = predicted)", ["Actual"] + cm["labels"],
          [[l] + row for l, row in zip(cm["labels"], cm["matrix"])])
except (OSError, KeyError, ValueError) as e:
    text(f"ML metrics could not be read: {e}")

story.append(Spacer(1, 8)); text("6. Post-quantum (PQC) logins", "Heading2")
text("Counts of PQC events stored in the SOC database. ML-KEM-768, ML-DSA-65 and AES-256-GCM.")
table("pqc_logins", "PQC events", ["Event", "Count"], [["Successful PQC logins", one("select count(*) from app_logs where event_type='pqc_login'")],
      ["Rejected PQC requests", one("select count(*) from app_logs where event_type='pqc_login_failed'")]])
text("Rejected means the encrypted request itself failed (for example tampered or replayed). A wrong password sent through PQC is logged as a normal failed login.")

SimpleDocTemplate(str(out / "soc_report.pdf"), pagesize=A4, leftMargin=45, rightMargin=45).build(story)
print(f"Report written: {out}/soc_report.pdf  (plus CSV files in {out}/)")
