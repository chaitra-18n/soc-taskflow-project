"""Run from the project root:  python report_page/install_reports.py"""
import shutil
from pathlib import Path

here = Path(__file__).resolve().parent
app = Path("soc_platform/backend/app.py")
if not app.is_file():
    raise SystemExit("STOPPED: run this inside ~/major")
src = app.read_text(encoding="utf-8")
anchor = "    app.register_blueprint(api_bp)\n"
if "reports_bp" not in src:
    imp = "from soc_platform.backend.api.routes import bp as api_bp\n"
    if src.count(anchor) != 1 or src.count(imp) != 1:
        raise SystemExit("STOPPED: app.py looks different than expected. Nothing was changed.")
    shutil.copy(app, str(app) + ".bak_reports")
    src = src.replace(imp, imp + "from soc_platform.backend.api.reports import bp as reports_bp\n")
    src = src.replace(anchor, anchor + "    app.register_blueprint(reports_bp)\n")
shutil.copy(here / "reports.py", "soc_platform/backend/api/reports.py")
shutil.copy(here / "soc_report.py", "soc_report.py")
app.write_text(src, encoding="utf-8")
print("[ok] report page installed. Restart the SOC and open http://localhost:5000/reports")
