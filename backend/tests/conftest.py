import json
import os
import tempfile

os.environ.setdefault("SENTINELX_LOG_LEVEL", "ERROR")
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.pop("VIRUSTOTAL_API_KEY", None)

import pytest
from fastapi.testclient import TestClient

from app import database
from app.ai.schemas import AlertIn
from app.config import Settings
from app.services import investigation_service


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(_env_file=None, anthropic_api_key=None, virustotal_api_key=None, database_url=f"sqlite:///{tmp_path}/t.db",
                    max_iterations=10, llm_backoff_base_seconds=0.0)


@pytest.fixture
def client(tmp_path):
    database.configure_database(f"sqlite:///{tmp_path}/api.db")
    from app.main import app
    database.init_db()
    investigation_service.set_llm_factory(None)
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def samples():
    from app.config import get_settings
    with open(get_settings().datasets_dir / "sample_alerts.json") as f:
        return {s["id"]: s["alert"] for s in json.load(f)["samples"]}


def make_alert(**kw) -> AlertIn:
    base = dict(alert_name="t", sender_email="a@example.org", subject="s", body="hello")
    base.update(kw)
    return AlertIn(**base)
