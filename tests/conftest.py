"""Unit-test isolation: point both components at throwaway databases/log dirs
BEFORE any project module reads its configuration."""
import os
import sys
import tempfile
from pathlib import Path

TMP = Path(tempfile.mkdtemp(prefix="sentinel-tests-"))
os.environ["SOC_DATABASE_URL"] = f"sqlite:///{TMP / 'soc_test.db'}"
os.environ["TARGET_DATABASE_URL"] = f"sqlite:///{TMP / 'target_test.db'}"
os.environ["TARGET_LOG_DIR"] = str(TMP / "logs")
os.environ["TARGET_ADMIN_PASSWORD"] = "AdminPass123"
os.environ["SOC_ADMIN_PASSWORD"] = "SocAdmin12345"
os.environ["N8N_ENABLED"] = "false"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
