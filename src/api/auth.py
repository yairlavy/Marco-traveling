"""
API authentication & session-ownership authorization (Vector 3 — IDOR).

Stage 2 of the API hardening. The CLI is untouched; this is purely the FastAPI
web surface.

Model
─────
Every visitor — Google **or** guest — receives a signed, HTTP-only cookie whose
payload is a single subject claim (`sub`):
  • Google sign-in → the verified Google `sub`.
  • Guest         → a server-minted `guest_<uuid>`.

Session ownership is tracked in a small SQLite table (`session_owners`) that maps
`session_id` (the LangGraph `thread_id`) → `owner_sub`, using **claim-on-first-use**:
the first authenticated caller to touch a session becomes its owner; any other
`sub` is rejected with 403. This closes the IDOR hole where changing the id in
`GET /session/{id}/state` exposed another user's plan.

Security properties
───────────────────
• The cookie is signed with `itsdangerous` (tamper-evident) — a client cannot
  forge or edit their `sub`.
• HTTP-only → not readable from JS (XSS cannot exfiltrate the session).
• SameSite/Secure are config-driven (`settings.cookie_samesite`, `cookie_secure`)
  so the same code works for same-site dev (Lax, no TLS) and cross-site prod
  (None + Secure over HTTPS).
• No LLM, no LangGraph core logic touched — this is a thin pre-graph ring.
"""
from __future__ import annotations

import secrets
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import date
from pathlib import Path
from typing import Deque, Dict, List, Optional

from fastapi import Depends, HTTPException, Request, Response
from itsdangerous import BadSignature, URLSafeTimedSerializer

from src.config.settings import settings
from src.utils.logger import get_logger

logger = get_logger("api_auth")

# Matches the GOOGLE_CLIENT_ID configured in the React app (marco-react/src/App.jsx).
_GOOGLE_CLIENT_ID = "388288217908-4vq5iopigfi4nd0h0lvu4o3c3ksstp6m.apps.googleusercontent.com"
_COOKIE_NAME = "marco_auth"
# Session ownership lives alongside the LangGraph checkpoints DB.
_DB_PATH = Path(__file__).parent.parent.parent / "data" / "checkpoints.db"


def _signer() -> URLSafeTimedSerializer:
    """Cookie signer. Reads the secret from settings (never os.getenv)."""
    return URLSafeTimedSerializer(settings.session_cookie_secret, salt="marco-session")


def _load_cookie(raw: str) -> dict:
    """Verify signature AND age. The browser's max_age is only a hint: without this
    check a copied cookie (and its `adm` flag) would stay valid forever."""
    return _signer().loads(raw, max_age=settings.cookie_max_age_seconds)


def _conn() -> sqlite3.Connection:
    """Open the checkpoints DB and ensure the session_owners table exists."""
    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)  # data/ is git-ignored
    conn = sqlite3.connect(str(_DB_PATH))
    conn.execute(
        "CREATE TABLE IF NOT EXISTS session_owners ("
        "session_id TEXT PRIMARY KEY, owner_sub TEXT NOT NULL, created REAL)"
    )
    return conn


def _admin_emails() -> set:
    """Lower-cased set of admin emails from settings.admin_emails (comma-separated)."""
    return {
        e.strip().lower()
        for e in (settings.admin_emails or "").split(",")
        if e.strip()
    }


def _verify_google_credential(credential: str) -> dict:
    """Verify a Google ID token and return its claims (incl. `sub`, `email`).
    Raises 401 on failure."""
    try:
        from google.oauth2 import id_token
        from google.auth.transport import requests as g_requests

        info = id_token.verify_oauth2_token(
            credential, g_requests.Request(), _GOOGLE_CLIENT_ID
        )
        return info
    except Exception as exc:  # invalid / expired / wrong-audience token
        logger.warning("api_auth.google_verify_failed error=%s", exc)
        raise HTTPException(status_code=401, detail="Invalid Google credential")


def issue_session_cookie(
    response: Response, *, credential: Optional[str], guest: bool
) -> str:
    """Mint the signed HTTP-only cookie for a Google user or a guest.

    Returns the resolved `sub`. Raises 400 if neither a credential nor guest=true
    was supplied.
    """
    is_admin = False
    if credential:
        info = _verify_google_credential(credential)
        sub = str(info["sub"])
        email = str(info.get("email") or "").lower()
        is_admin = bool(email) and email in _admin_emails()
    elif guest:
        sub = f"guest_{uuid.uuid4().hex}"
    else:
        raise HTTPException(
            status_code=400, detail="Provide a Google `credential` or set `guest=true`."
        )

    # The admin flag is stamped into the SIGNED cookie at login (verified server-side),
    # so it cannot be forged client-side (issue #1).
    payload = {"sub": sub}
    if is_admin:
        payload["adm"] = True
    token = _signer().dumps(payload)
    response.set_cookie(
        key=_COOKIE_NAME,
        value=token,
        max_age=settings.cookie_max_age_seconds,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )
    logger.info("api_auth.session_issued sub_kind=%s", "guest" if guest and not credential else "google")
    return sub


def current_user(request: Request) -> str:
    """FastAPI dependency: resolve the authenticated `sub` from the signed cookie.

    Raises 401 when the cookie is absent or its signature is invalid.
    """
    raw = request.cookies.get(_COOKIE_NAME)
    if not raw:
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        data = _load_cookie(raw)
        sub = data["sub"]
        if not isinstance(sub, str) or not sub:
            raise ValueError("empty sub")
        return sub
    except (BadSignature, KeyError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid session")


def assert_session_owner(session_id: str, user_sub: str) -> str:
    """Core claim-on-first-use ownership check (no FastAPI wiring).

    Shared by the `require_session_owner` dependency (path-param routes) and by
    routes that carry `session_id` in the request *body* (e.g. POST /chat), where
    the dependency's path-param resolution does not apply. Raises 403 on mismatch.
    """
    conn = _conn()
    try:
        row = conn.execute(
            "SELECT owner_sub FROM session_owners WHERE session_id = ?", (session_id,)
        ).fetchone()
        if row is None:
            # Session-exhaustion bound (red-team UI#1): before claiming a NEW
            # session, evict this owner's oldest sessions so no identity can hold
            # more than `max_sessions_per_owner` at once. Runs inside the same
            # connection/transaction as the claim.
            _evict_oldest_over_cap(conn, user_sub)
            # Atomic claim — INSERT OR IGNORE then re-read handles a race where two
            # concurrent first requests try to claim the same id.
            conn.execute(
                "INSERT OR IGNORE INTO session_owners (session_id, owner_sub, created) "
                "VALUES (?, ?, ?)",
                (session_id, user_sub, time.time()),
            )
            conn.commit()
            row = conn.execute(
                "SELECT owner_sub FROM session_owners WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        owner = row[0] if row else user_sub
    finally:
        conn.close()

    if owner != user_sub:
        logger.warning(
            "api_auth.idor_blocked session=%s owner=%s caller=%s",
            session_id, owner[:12], user_sub[:12],
        )
        raise HTTPException(status_code=403, detail="You do not have access to this session")
    return session_id


def require_session_owner(
    session_id: str, user_sub: str = Depends(current_user)
) -> str:
    """FastAPI dependency: enforce that `user_sub` owns `session_id` (from the
    route's path parameter). Thin wrapper over `assert_session_owner`."""
    return assert_session_owner(session_id, user_sub)


def require_admin(request: Request) -> str:
    """FastAPI dependency: allow only an admin caller (issue #1 — log access).

    Admin is the signed `adm` claim stamped at Google sign-in for a configured
    admin email. Guests and ordinary users are rejected with 403. Returns the sub.
    """
    raw = request.cookies.get(_COOKIE_NAME)
    if not raw:
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        data = _load_cookie(raw)
    except BadSignature:
        raise HTTPException(status_code=401, detail="Invalid session")
    if not data.get("adm"):
        logger.warning("api_auth.admin_denied sub=%s", str(data.get("sub", ""))[:12])
        raise HTTPException(status_code=403, detail="Admin access required")
    return str(data["sub"])


def list_owned_sessions(user_sub: str) -> List[str]:
    """Return the session ids owned by `user_sub` (for GET /sessions scoping)."""
    conn = _conn()
    try:
        rows = conn.execute(
            "SELECT session_id FROM session_owners WHERE owner_sub = ?", (user_sub,)
        ).fetchall()
    finally:
        conn.close()
    return [r[0] for r in rows]


def delete_owned_session(session_id: str, user_sub: str) -> None:
    """Remove the ownership row when a session is deleted (best-effort)."""
    conn = _conn()
    try:
        conn.execute(
            "DELETE FROM session_owners WHERE session_id = ? AND owner_sub = ?",
            (session_id, user_sub),
        )
        conn.commit()
    finally:
        conn.close()


# ── Server-minted session ids (red-team 3.2 — IDOR residual) ─────────────────

def new_session_id() -> str:
    """Mint an unguessable session id server-side.

    The ownership model (claim-on-first-use) is only as strong as the id's
    unguessability. The API accepts client-supplied ids (regex-bounded), so a
    code-reader who learns a predictable client scheme could pre-claim a victim's
    future ids (session squatting / targeted denial). Callers should prefer this
    helper; `secrets.token_urlsafe(24)` is 32 url-safe chars, well within the
    `^[A-Za-z0-9_-]{8,128}$` Pydantic bound and infeasible to guess.
    """
    return secrets.token_urlsafe(24)


# ── Session-exhaustion cap (red-team UI#1) ───────────────────────────────────

def _evict_oldest_over_cap(conn: sqlite3.Connection, user_sub: str) -> None:
    """Evict this owner's oldest sessions so the live count stays < the cap.

    Called inside `assert_session_owner` right before a NEW claim. Deletes the
    ownership rows AND best-effort the LangGraph checkpoint rows for the evicted
    ids, so the bound reclaims memory rather than only the ownership table.
    """
    cap = max(1, settings.max_sessions_per_owner)
    rows = conn.execute(
        "SELECT session_id FROM session_owners WHERE owner_sub = ? ORDER BY created ASC",
        (user_sub,),
    ).fetchall()
    # Keep (cap - 1) so that after the imminent claim the owner holds exactly cap.
    overflow = len(rows) - (cap - 1)
    if overflow <= 0:
        return
    victims = [r[0] for r in rows[:overflow]]
    placeholders = ",".join("?" for _ in victims)
    conn.execute(
        f"DELETE FROM session_owners WHERE session_id IN ({placeholders})", victims
    )
    # LangGraph state lives in settings.checkpoints_db_path, not in this DB. If it
    # survived, the evicted id would be unowned and the next caller could claim it.
    try:
        lg_conn = sqlite3.connect(str(settings.checkpoints_db_path))
        try:
            for tbl in ("checkpoints", "writes"):
                lg_conn.execute(
                    f"DELETE FROM {tbl} WHERE thread_id IN ({placeholders})", victims
                )
            lg_conn.commit()
        finally:
            lg_conn.close()
    except sqlite3.OperationalError as exc:
        logger.warning("api_auth.checkpoint_gc_failed error=%s", exc)
    logger.info("api_auth.session_cap_evicted owner=%s count=%d", user_sub[:12], len(victims))


# ── Per-identity abuse controls (red-team UI#2 / DoW 3.1) ────────────────────
# Keyed on the signed cookie `sub`, NOT the client IP, so rotating IPs behind a
# proxy/VPN cannot multiply an attacker's budget. Pure in-memory + SQLite; no
# LLM, no network.

_OWNER_HITS: Dict[str, Deque[float]] = defaultdict(deque)
_OWNER_LOCK = threading.Lock()
_STREAMS: Dict[str, int] = defaultdict(int)
_STREAM_LOCK = threading.Lock()


def check_owner_rate_limit(user_sub: str) -> None:
    """Sliding-window per-identity rate limit. Raises 429 when exceeded."""
    limit = max(1, settings.owner_rate_per_minute)
    now = time.time()
    with _OWNER_LOCK:
        hits = _OWNER_HITS[user_sub]
        cutoff = now - 60.0
        while hits and hits[0] < cutoff:
            hits.popleft()
        if len(hits) >= limit:
            logger.warning("api_auth.owner_rate_limited sub=%s", user_sub[:12])
            raise HTTPException(status_code=429, detail="Too many requests — slow down.")
        hits.append(now)


def record_and_check_daily_budget(user_sub: str) -> None:
    """Persistent per-identity daily turn budget (Denial-of-Wallet backstop).

    Increments today's turn count for `user_sub` and raises 429 when the budget
    is exhausted. Survives restarts (SQLite), unlike the per-turn circuit breaker
    (#31), so it bounds spend across turns AND sessions for one identity.
    """
    budget = max(1, settings.max_turns_per_day)
    today = date.today().isoformat()
    conn = _conn()
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS owner_usage ("
            "owner_sub TEXT, day TEXT, turns INTEGER, PRIMARY KEY (owner_sub, day))"
        )
        conn.execute(
            "INSERT INTO owner_usage (owner_sub, day, turns) VALUES (?, ?, 1) "
            "ON CONFLICT(owner_sub, day) DO UPDATE SET turns = turns + 1",
            (user_sub, today),
        )
        conn.commit()
        turns = conn.execute(
            "SELECT turns FROM owner_usage WHERE owner_sub = ? AND day = ?",
            (user_sub, today),
        ).fetchone()[0]
    finally:
        conn.close()
    if turns > budget:
        logger.warning("api_auth.daily_budget_exceeded sub=%s turns=%d", user_sub[:12], turns)
        raise HTTPException(
            status_code=429,
            detail="Daily usage limit reached. Please try again tomorrow.",
        )


def enforce_owner_quota(user_sub: str = Depends(current_user)) -> str:
    """FastAPI dependency: per-identity rate limit + daily budget in one gate.

    Inject into every budget-spending route (/chat, /chat/stream, /resume) so the
    abuse controls run before any graph/LLM/Serper work. Returns the sub.
    """
    check_owner_rate_limit(user_sub)
    record_and_check_daily_budget(user_sub)
    return user_sub


class stream_slot:
    """Context manager bounding concurrent SSE streams per identity (UI#6).

    Increments a per-sub counter on enter (raises 429 over the cap) and always
    decrements on exit — so a dropped/leaked SSE connection cannot accumulate
    open slots. Used by the /chat/stream generator's finally block.
    """

    def __init__(self, user_sub: str):
        self.user_sub = user_sub

    def __enter__(self):
        cap = max(1, settings.max_concurrent_streams_per_owner)
        with _STREAM_LOCK:
            if _STREAMS[self.user_sub] >= cap:
                raise HTTPException(status_code=429, detail="Too many open streams.")
            _STREAMS[self.user_sub] += 1
        return self

    def __exit__(self, *exc):
        with _STREAM_LOCK:
            if _STREAMS[self.user_sub] > 0:
                _STREAMS[self.user_sub] -= 1
        return False
