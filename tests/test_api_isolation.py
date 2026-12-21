"""Regression tests for the API perimeter: state isolation, cookie age, client IP, availability."""

import inspect
import sqlite3
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import src.api.auth as auth
import src.api.main as main
from src.config.settings import settings


@pytest.fixture(autouse=True)
def tmp_dbs(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "_DB_PATH", tmp_path / "data" / "checkpoints.db")
    monkeypatch.setattr(settings, "cache_dir", tmp_path)


def _request(cookie=None, headers=None, host="10.0.0.1"):
    return SimpleNamespace(
        cookies={"marco_auth": cookie} if cookie else {},
        headers=headers or {},
        client=SimpleNamespace(host=host),
    )


def test_evicted_session_state_is_deleted_from_the_graph_db(monkeypatch):
    monkeypatch.setattr(settings, "max_sessions_per_owner", 1)
    with sqlite3.connect(settings.checkpoints_db_path) as conn:
        for table in ("checkpoints", "writes"):
            conn.execute(f"CREATE TABLE {table} (thread_id TEXT)")
            conn.execute(f"INSERT INTO {table} VALUES ('session-old')")

    auth.assert_session_owner("session-old", "guest_a")
    auth.assert_session_owner("session-new", "guest_a")  # evicts session-old

    with sqlite3.connect(settings.checkpoints_db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM writes").fetchone()[0] == 0


def test_cookie_older_than_max_age_is_rejected(monkeypatch):
    token = auth._signer().dumps({"sub": "guest_a", "adm": True})
    assert auth.current_user(_request(token)) == "guest_a"
    monkeypatch.setattr(settings, "cookie_max_age_seconds", -1)
    for check in (auth.current_user, auth.require_admin):
        with pytest.raises(HTTPException) as exc:
            check(_request(token))
        assert exc.value.status_code == 401


def test_cache_miss_does_not_return_another_users_question():
    miss = {"cache_status": "miss", "cache_matched_query": "honeymoon for Dana, 4000 dollars"}
    assert main._get_cache_matched_query(miss) == ""
    assert main._get_cache_matched_query({**miss, "cache_status": "hit"}) != ""


def test_client_ip_uses_the_edge_header_only_on_railway(monkeypatch):
    req = _request(headers={"x-real-ip": "203.0.113.7"})
    assert main._client_ip(req) == "10.0.0.1"
    monkeypatch.setattr(settings, "railway_environment_name", "production")
    assert main._client_ip(req) == "203.0.113.7"


def test_routes_that_call_an_llm_do_not_block_the_event_loop():
    for route in (main.api_validate, main.api_extract_trip):
        assert not inspect.iscoroutinefunction(route)


def test_extract_trip_survives_a_provider_error(monkeypatch):
    import src.agents.validator as validator

    def boom():
        raise RuntimeError("provider down")

    monkeypatch.setattr(validator, "_get_groq_model", boom)
    route = inspect.unwrap(main.api_extract_trip)
    assert route(request=None, body=main._ExtractRequest(text="5 days in Rome"), _user="guest_a") == {}
