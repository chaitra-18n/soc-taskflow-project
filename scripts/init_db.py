"""Create both databases and the initial accounts (idempotent).

    python scripts/init_db.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from soc_platform.backend.database.db import init_db  # noqa: E402
from target_app.backend.app import create_app  # noqa: E402

if __name__ == "__main__":
    create_app()      # creates the TaskFlow schema + admin account
    init_db()         # creates the SOC schema + admin/analyst accounts
    print("Databases ready. Credentials: target_app/instance/initial_admin_credentials.txt, "
          "soc_platform/instance/initial_credentials.txt")
