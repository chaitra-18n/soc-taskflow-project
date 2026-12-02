"""Date-range report page for the SOC: /reports (sign-in required)."""
import io
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

from flask import Blueprint, request, send_file
from markupsafe import escape

from config import settings as S
from .auth import current_user

bp = Blueprint("soc_reports", __name__)
ROOT = Path(__file__).resolve().parents[3]


def page(message="", status=200):
    today = date.today().isoformat()
    if current_user():
        body = f"""<form action="/reports/download" method="get">
<p><label>From <input type="date" name="from" value="{today}" required></label></p>
<p><label>To <input type="date" name="to" value="{today}" required></label></p>
<p><button type="submit">Download report</button></p></form>"""
    else:
        body = '<p>Please <a href="/">sign in to the SOC</a> first, then open this page again.</p>'
    return (f"""<!doctype html><meta charset="utf-8"><title>SOC reports</title>
<style>body{{font-family:sans-serif;max-width:420px;margin:60px auto;padding:0 16px}}
input,button{{font-size:16px;padding:6px}}</style>
<h2>SOC analytics report</h2><p><b>{escape(message)}</b></p>{body}<p><a href="/">Back to dashboard</a></p>""", status)


@bp.get("/reports")
def form():
    return page()


@bp.get("/reports/download")
def download():
    if not current_user():
        return page(status=401)
    try:
        start = date.fromisoformat(request.args.get("from", ""))
        end = date.fromisoformat(request.args.get("to", ""))
    except ValueError:
        return page("Choose both dates.", 400)
    if start > end:
        return page("The From date is after the To date.", 400)
    with tempfile.TemporaryDirectory() as tmp:
        run = subprocess.run(
            [sys.executable, str(ROOT / "soc_report.py"), "--db", str(S.SOC_DIR / "instance" / "soc.db"),
             "--metrics", str(S.SOC_DIR / "ml_models" / "metrics.json"), "--out", tmp,
             "--from", start.isoformat(), "--to", end.isoformat()],
            capture_output=True, text=True, timeout=120)
        if run.returncode != 0:
            print(run.stderr, file=sys.stderr)
            return page("The report could not be made. See the SOC terminal for the error.", 500)
        pdf = (Path(tmp) / "soc_report.pdf").read_bytes()
    return send_file(io.BytesIO(pdf), mimetype="application/pdf", as_attachment=True,
                     download_name=f"soc_report_{start}_to_{end}.pdf")
