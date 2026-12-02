#!/usr/bin/env python3
"""SOC analytics report (PDF + CSV). Run from the project folder:  python soc_report.py
Reads the database in read-only mode."""
import argparse, csv, json, sqlite3, time
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import CondPageBreak, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics.charts.piecharts import Pie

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

def when(ts, f="%d %b %Y %H:%M"):
    return time.strftime(f, time.localtime(ts)) if ts else "-"

def nice(s):
    s = str(s if s not in (None, "") else "unknown").replace("_", " ")
    if s.lower() in ("ml", "pqc"):
        return s.upper()
    return s[:1].upper() + s[1:]

def pct(part, whole):
    return f"{100 * part / whole:.0f}%" if whole else "-"

def count(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"

def save_csv(name, head, rows):
    with open(out / f"{name}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(head)
        # stop spreadsheet programs treating logged text as a formula
        w.writerows([["'" + v if isinstance(v, str) and v[:1] in "=+-@" else v for v in r] for r in rows])

H = colors.HexColor
NAVY, BLUE, GREY, PALE = H("#0f1b33"), H("#2f6fdb"), H("#5b6577"), H("#f2f5fa")
SEV = {"critical": H("#c62828"), "high": H("#ef6c00"), "medium": H("#f2b705"), "low": H("#2e9d57")}
W = 515
body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13)
small = ParagraphStyle("s", parent=body, fontSize=8.5, leading=11, textColor=GREY)
white = ParagraphStyle("w", parent=body, textColor=colors.white)

def P(s, style=body):
    return Paragraph(escape(str(s)), style)

def box(data, widths, extra=()):
    t = Table(data, colWidths=widths)
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 7),
                           ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5), *extra]))
    return t

def section(title, note=""):
    story.append(CondPageBreak(170))
    story.append(Spacer(1, 16))
    story.append(box([[Paragraph(f"<b><font size=13>{escape(title)}</font></b>", body)]], [W],
                     [("LINEBELOW", (0, 0), (-1, -1), 2, BLUE)]))
    if note:
        story.append(P(note, small))
    story.append(Spacer(1, 7))

def grid(name, head, rows, widths):
    save_csv(name, head, rows)
    if not rows:
        story.append(P("Nothing recorded in this period.", small)); return
    data = [[Paragraph(f"<b>{escape(h)}</b>", white) for h in head]] + [[P("-" if v is None else v) for v in r] for r in rows]
    t = box(data, widths, [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE])])
    t.repeatRows = 1
    story.append(t)

def bars(title, rows, color=BLUE, total=None):
    if not rows:
        story.append(P(f"{title}: nothing recorded in this period.", small)); return
    top, total = max(r[1] for r in rows) or 1, total or sum(r[1] for r in rows)
    d = Drawing(W, 18 * len(rows))
    for i, (label, n) in enumerate(rows):
        y = 18 * (len(rows) - 1 - i) + 4
        d.add(String(0, y + 2, nice(label)[:38], fontSize=8.5, fillColor=NAVY))
        d.add(Rect(190, y, 250, 11, fillColor=PALE, strokeColor=None))
        d.add(Rect(190, y, 250 * n / top, 11, fillColor=color, strokeColor=None))
        d.add(String(447, y + 2, f"{n}  ({pct(n, total)})", fontSize=8.5, fillColor=NAVY))
    story.append(KeepTogether([P(title), Spacer(1, 4), d, Spacer(1, 8)]))

def columns(title, labels, values):
    top = max(values) or 1
    d = Drawing(W, 112)
    step = W / len(values)
    for i, (label, n) in enumerate(zip(labels, values)):
        h = 80 * n / top
        d.add(Rect(i * step + 2, 14, step - 4, h, fillColor=BLUE, strokeColor=None))
        if n:
            d.add(String(i * step + step / 2, 17 + h, str(n), fontSize=7, textAnchor="middle", fillColor=NAVY))
        d.add(String(i * step + step / 2, 3, str(label), fontSize=7, textAnchor="middle", fillColor=GREY))
    story.append(KeepTogether([P(title), Spacer(1, 4), d]))

# ---------------------------------------------------------------- numbers used on page 1
events, incidents, alerts = (one(f"select count(*) from {t}") for t in ("security_events", "incidents", "alerts"))
serious = one("select count(*) from incidents where lower(severity) in ('critical','high')")
attackers = one("select count(distinct source_ip) from incidents")
acked = one("select count(*) from alerts where acknowledged_at is not null")
resolved = one("select count(*) from alerts where resolved_at is not null")
both = one("select count(*) from incidents where network_event_count > 0 and app_event_count > 0")
suricata = one("select count(*) from security_events where category='suricata_alert'")
types = q("select category, count(*) from incidents group by 1 order by 2 desc")
sources = q("select source_ip, count(*), max(risk_score) from incidents group by 1 order by 2 desc, 3 desc limit 8")
first, last = q("select min(ts), max(ts) from security_events")[0]

period = f"{a.start or 'beginning'} to {a.end or 'today'}"
story.append(box([[Paragraph("<font size=21><b>Security Operations Report</b></font>", ParagraphStyle("t", parent=white, leading=27))],
                  [P(f"Period: {period}     |     Generated: {when(time.time())}", white)]], [W],
                 [("BACKGROUND", (0, 0), (-1, -1), NAVY), ("LEFTPADDING", (0, 0), (-1, -1), 14),
                  ("TOPPADDING", (0, 0), (-1, 0), 14), ("BOTTOMPADDING", (0, -1), (-1, -1), 12)]))
story.append(Spacer(1, 10))

def card(value, label, color):
    st = ParagraphStyle("c", parent=body, alignment=1, leading=28)
    return [Paragraph(f"<font size=23 color='{color}'><b>{value}</b></font>", st), Paragraph(label, ParagraphStyle("cl", parent=small, alignment=1))]

story.append(box([[card(incidents, "Incidents", "#2f6fdb"), card(serious, "Critical or high", "#c62828"),
                   card(attackers, "Source IPs", "#ef6c00"), card(alerts, "Alerts raised", "#0f1b33"),
                   card(pct(resolved, alerts), "Alerts resolved", "#2e9d57")]], [W / 5] * 5,
                 [("BACKGROUND", (0, 0), (-1, -1), PALE), ("LINEAFTER", (0, 0), (-2, -1), 3, colors.white)]))

section("What happened, in short")
findings = []
if not incidents:
    findings.append(f"No incidents were recorded in this period ({count(events, 'security event')}). This can also mean the SOC or a sensor was not running.")
else:
    findings.append(f"{count(events, 'security event')} led to {count(incidents, 'incident')}.")
    findings.append(f"Most frequent incident type: {nice(types[0][0])} ({types[0][1]} of {incidents}).")
    findings.append(f"{serious} of {incidents} incidents ({pct(serious, incidents)}) were rated critical or high.")
    findings.append(f"Most active source: {sources[0][0]}, with {count(sources[0][1], 'incident')}.")
    findings.append(f"{both} of {incidents} incidents had evidence from BOTH the network and the application.")
    if suricata:
        findings.append(f"Suricata contributed {count(suricata, 'signature alert event')}.")
if alerts:
    findings.append(f"{count(alerts - acked, 'alert')} of {alerts} not yet acknowledged; {alerts - resolved} not yet resolved.")
for f in findings:
    story.append(Paragraph(escape(f), body, bulletText="•"))

section("How serious was it?", "Incidents by severity.")
order = list(SEV)
sev = sorted(q("select lower(severity), count(*) from incidents group by 1"), key=lambda r: order.index(r[0]) if r[0] in order else 9)
save_csv("incidents_by_severity", ["Severity", "Incidents"], sev)
if sev:
    d = Drawing(W, 130)
    pie = Pie(); pie.x, pie.y, pie.width, pie.height = 40, 5, 120, 120
    pie.data = [n for _, n in sev]; pie.labels = None; pie.innerRadiusFraction = .55
    pie.slices.strokeColor = colors.white
    for i, (name, n) in enumerate(sev):
        pie.slices[i].fillColor = SEV.get(name, GREY)
        d.add(Rect(220, 100 - 22 * i, 11, 11, fillColor=SEV.get(name, GREY), strokeColor=None))
        d.add(String(238, 102 - 22 * i, f"{nice(name)}: {n}  ({pct(n, incidents)})", fontSize=10, fillColor=NAVY))
    d.add(pie)
    story.append(d)
else:
    story.append(P("Nothing recorded in this period.", small))

section("What kind of attacks?")
save_csv("incidents_by_type", ["Type", "Incidents"], types)
bars("Incidents by type", types)

section("When did they happen?")
hours = dict(q("select cast(strftime('%H', ts, 'unixepoch', 'localtime') as integer), count(*) from security_events group by 1"))
columns("Security events by hour of day (0 to 23)", list(range(24)), [hours.get(h, 0) for h in range(24)])
days = q("select date(ts,'unixepoch','localtime'), count(*) from security_events group by 1 order by 1 desc limit 14")[::-1]
save_csv("events_by_day", ["Day", "Events"], days)
if len(days) > 1:
    columns("Security events by day (latest 14 days with events)", [x[0][5:] for x in days], [x[1] for x in days])

section("Who attacked?", "Source IPs ranked by number of incidents. Local 127.x addresses are lab simulations.")
grid("top_sources", ["Source IP", "Incidents", "Highest risk score"], [[ip, n, f"{r:.0f}"] for ip, n, r in sources], [255, 110, 150])

section("Top 5 incidents to look at", "Ranked by risk score.")
rows = q("select title, severity, risk_score, source_ip, last_seen, network_event_count, app_event_count, explanation, status "
         "from incidents order by risk_score desc, last_seen desc limit 5")
if not rows:
    story.append(P("Nothing recorded in this period.", small))
for title, s, risk, ip, ts, net, app, why, status in rows:
    why = str(why or "")
    why = why[:420] + ("..." if len(why) > 420 else "")
    story.append(KeepTogether([box(
        [[Paragraph(f"<b>{escape(str(title))}</b>", body)],
         [P(f"{nice(s)}  |  risk {risk:.0f}  |  from {ip}  |  last seen {when(ts)}  |  network events {net}, application events {app}  |  status: {status}", small)],
         [P(why)]], [W], [("BACKGROUND", (0, 0), (-1, -1), PALE), ("LINEBEFORE", (0, 0), (0, -1), 5, SEV.get(str(s).lower(), GREY))]), Spacer(1, 7)]))

section("Which part of the system detected it?", "Counts of security events.")
bars("By source", q("select source_type, count(*) from security_events group by 1 order by 2 desc"))
bars("By detection method", q("select detection_method, count(*) from security_events group by 1 order by 2 desc"), H("#6a4fc4"))
bars("Network records by capture tool", q("select capture_source, count(*) from network_logs group by 1 order by 2 desc"), H("#13857a"))
sigs = q("select description, count(*) from security_events where category='suricata_alert' group by 1 order by 2 desc limit 6")
if sigs:
    story.append(P("Most frequent Suricata findings"))
    grid("suricata_findings", ["Finding", "Events"], sigs, [430, 85])

section("How were alerts handled?")
bars("Raised, acknowledged and resolved", [("Raised", alerts), ("Acknowledged", acked), ("Resolved", resolved)] if alerts else [], H("#2e9d57"), total=alerts)
grid("notifications", ["Notification channel", "Status", "Count"], q("select channel, status, count(*) from notifications group by 1,2 order by 1,2"), [255, 150, 110])

section("Recommended next steps", "Taken from the actions your SOC attached to the alerts, most severe first.")
actions = []
for (raw,) in q("select recommended_actions from alerts order by risk_score desc"):
    try:
        items = json.loads(raw)
    except (TypeError, ValueError):
        continue
    for it in items if isinstance(items, list) else []:
        if isinstance(it, dict):
            it = next((it[k] for k in ("title", "label", "description", "action", "action_type") if it.get(k)), None)
        if it and str(it) not in actions:
            actions.append(str(it))
if alerts > acked:
    actions.insert(0, f"Review the {count(alerts - acked, 'alert')} not yet acknowledged.")
for i, it in enumerate(actions[:7], 1):
    story.append(Paragraph(escape(it), body, bulletText=f"{i}."))
if not actions:
    story.append(P("No actions recorded for this period.", small))

section("Post-quantum (PQC) login", "ML-KEM-768 key exchange, ML-DSA-65 signatures, AES-256-GCM encryption.")
grid("pqc_logins", ["Event", "Count"], [["Successful PQC logins", one("select count(*) from app_logs where event_type='pqc_login'")],
     ["Rejected PQC requests (for example tampered or replayed)", one("select count(*) from app_logs where event_type='pqc_login_failed'")]], [430, 85])

section("Machine learning model quality", "Offline test results from model training. They do NOT change with the dates and are not live accuracy.")
try:
    m = json.loads(Path(a.metrics).read_text())
    rf = m["random_forest"]
    story.append(P(f"Random Forest: accuracy {rf['accuracy']:.2%}, macro F1 {rf['macro_f1']:.2%}, tested on {m['n_test']} held-out samples. "
                   f"Isolation Forest ROC AUC: {m['isolation_forest']['roc_auc_attack_vs_benign']:.3f}."))
    story.append(Spacer(1, 6))
    grid("ml_per_class", ["Class", "Precision", "Recall", "F1", "Test samples"],
         [[nice(k), f"{v['precision']:.1%}", f"{v['recall']:.1%}", f"{v['f1-score']:.1%}", int(v["support"])] for k, v in rf["per_class"].items()],
         [155, 90, 90, 90, 90])
    cm = rf["confusion_matrix"]
    story.append(Spacer(1, 8)); story.append(P("Confusion matrix (rows = actual, columns = predicted)")); story.append(Spacer(1, 4))
    grid("confusion_matrix", ["Actual"] + [nice(x) for x in cm["labels"]],
         [[nice(l)] + row for l, row in zip(cm["labels"], cm["matrix"])], [115] + [400 / len(cm["labels"])] * len(cm["labels"]))
except (OSError, KeyError, ValueError) as e:
    story.append(P(f"ML metrics could not be read: {e}"))

section("About the data")
span = f"Security events run from {when(first)} to {when(last)}. " if first else ""
origins = ", ".join(f"{nice(o)}: {n}" for o, n in q("select origin, count(*) from security_events group by 1 order by 2 desc"))
story.append(P(f"{span}Records: {one('select count(*) from app_logs')} application, {one('select count(*) from network_logs')} network. "
               f"Event origin: {origins or 'none'}."))

def footer(c, doc):
    c.setFont("Helvetica", 8); c.setFillColor(GREY)
    c.drawString(40, 22, "Sentinel SOC  |  " + period)
    c.drawRightString(A4[0] - 40, 22, f"Page {doc.page}")

SimpleDocTemplate(str(out / "soc_report.pdf"), pagesize=A4, leftMargin=40, rightMargin=40, topMargin=34, bottomMargin=40,
                  title="Security Operations Report").build(story, onFirstPage=footer, onLaterPages=footer)
print(f"Report written: {out}/soc_report.pdf  (plus CSV files in {out}/)")
