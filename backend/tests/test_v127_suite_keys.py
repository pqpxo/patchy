"""Keys from SWSuite's shared secrets.json win over .env and Settings, and lock those alert fields."""
import json

import pytest

from app import alerts, suite_keys
from app.config import settings


@pytest.fixture()
def suite(tmp_path, monkeypatch):
    path = tmp_path / "secrets.json"
    monkeypatch.setattr(suite_keys, "PATH", str(path))
    monkeypatch.setattr(suite_keys, "_cache", (None, {}))

    def write(data):
        path.write_text(json.dumps(data))
        suite_keys._cache = (None, {})  # mtime can repeat within a test
    return write


def test_tokens_come_from_the_suite(suite, monkeypatch):
    monkeypatch.setattr(settings, "_github_token", "from-env")
    suite({})
    assert settings.github_token == "from-env"
    suite({"GITHUB_TOKEN": "from-suite", "NVD_API_KEY": "nvd"})
    assert settings.github_token == "from-suite" and settings.nvd_api_key == "nvd"


def test_alert_secrets_are_locked_in_the_suite(db, suite, monkeypatch):
    monkeypatch.setenv("PUSHOVER_TOKEN", "env-token")
    suite({"PUSHOVER_TOKEN": "suite-token"})
    assert alerts.values(db)["pushover_token"] == "suite-token"
    f = alerts.fields(db)["pushover_token"]
    assert f["source"] == "suite" and f["set"] is True and f["value"] is None
    assert alerts.fields(db)["smtp_password"]["set"] is False
    with pytest.raises(ValueError, match="SWSuite"):
        alerts.save_destinations(db, {"smtp_password": "x"})
    alerts.save_destinations(db, {"smtp_host": "mail.example.com"})  # the rest stays editable here


def test_standalone_is_unchanged(db, tmp_path, monkeypatch):
    monkeypatch.setattr(suite_keys, "PATH", str(tmp_path / "missing" / "secrets.json"))
    assert alerts.fields(db)["pushover_token"]["source"] is None
    alerts.save_destinations(db, {"pushover_token": "t"})
    assert alerts.values(db)["pushover_token"] == "t"
