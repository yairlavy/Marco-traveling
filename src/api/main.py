import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.encoders import jsonable_encoder

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from langgraph.errors import GraphInterrupt
from langgraph.types import Command

from fastapi import Depends, Response

from src.config.settings import settings
from src.utils.logger import get_logger
from src.services.output_sanitizer import sanitize_for_web
from src.api.validation import (
    ChatRequest, ResumeRequest, RenameRequest, AuthRequest,
    SessionIdPath, MessageQuery, CaptchaQuery,
)
from src.api.auth import (
    current_user, require_session_owner, assert_session_owner, issue_session_cookie,
    list_owned_sessions, delete_owned_session, require_admin,
    enforce_owner_quota, stream_slot, new_session_id,
)
from src.utils.timing import set_request, record
import time as _time

try:
    from src.graph.workflow import graph as travel_graph
except Exception as _graph_err:
    import logging as _logging
    _logging.getLogger("startup").error("Graph failed to load: %s", _graph_err)
    travel_graph = None

logger = get_logger("api")

app = FastAPI(title="Marco Travel Agent API")

# ── Rate limiting (Vector 4 — Denial of Wallet / bot abuse) ──────────────────
# IP-keyed in Stage 1 (no auth yet). Stage 2 will upgrade the key_func to the
# authenticated user. No global default limit, so cheap polling endpoints
# (/session/state, /logs/stream, /sessions) are unaffected — only the budget-
# spending chat routes carry an explicit per-route limit (decorators below).
def _client_ip(request: Request) -> str:
    """Behind Railway every request comes from its edge, so the socket address would
    put all visitors in one bucket. The edge overwrites X-Real-IP, so it is safe there
    and only there: https://docs.railway.com/networking/public-networking/specs-and-limits
    """
    if settings.railway_environment_name:
        return request.headers.get("x-real-ip") or get_remote_address(request)
    return get_remote_address(request)


limiter = Limiter(key_func=_client_ip, default_limits=[])
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


def _verify_captcha(token: Optional[str], remote_ip: Optional[str]) -> None:
    """Vector 4: verify a Cloudflare Turnstile token at connection establishment.

    No-op when TURNSTILE_SECRET is unset (local/dev), so the existing flow is
    unchanged until a secret is configured. Raises HTTP 429 on a missing/failed
    token. Pure, fail-safe: a Turnstile outage degrades to a block, never a crash.
    """
    secret = settings.turnstile_secret
    if not secret:
        return
    if not token:
        raise HTTPException(status_code=429, detail="Captcha required")
    try:
        resp = httpx.post(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data={"secret": secret, "response": token, "remoteip": remote_ip or ""},
            timeout=5.0,
        )
        ok = bool(resp.json().get("success"))
    except Exception:
        ok = False
    if not ok:
        raise HTTPException(status_code=429, detail="Captcha verification failed")


@app.on_event("startup")
async def _apply_api_secure_posture():
    """Opt the internet-facing API into fail-closed security at startup.

    The two global toggles (security_strict_mode, inbound_semantic_scan) default
    to False so the local CLI stays fail-open (SECURITY.md §9). The HTTP server is
    the exposed surface, so unless API_STRICT_SECURITY=false it flips both ON for
    *this process only*: missing Safe Browsing key → URLs in web content are
    blocked (fail-closed, Step 4), and paraphrased injection the regex misses is
    caught by the embeddings semantic scan (Step 6b). No LLM/network added —
    preserves invariant #6/#27.
    """
    from src.utils.logger import get_logger as _get_logger
    _log = _get_logger("startup")
    if settings.api_strict_security:
        # Fail-CLOSED on a weak cookie-signing secret (#19 / T9 Identity Spoofing).
        # The internet-facing server signs the auth cookie with this secret; if it
        # is still the published dev default, anyone can forge a `sub` and bypass
        # the IDOR/ownership controls. Refuse to start the hardened server rather
        # than silently accept forgeable identities. The CLI is unaffected (it has
        # no cookie surface; validate_startup already flags this for run.py).
        if settings.session_cookie_secret == "dev-insecure-change-me":
            raise RuntimeError(
                "Refusing to start API in strict posture with the default "
                "SESSION_COOKIE_SECRET — auth cookies would be forgeable (T9 / "
                "IDOR). Generate one with: python -c \"import secrets; "
                "print(secrets.token_hex(32))\" and set SESSION_COOKIE_SECRET in "
                ".env, or set API_STRICT_SECURITY=false for local debugging only."
            )
        settings.security_strict_mode = True
        settings.inbound_semantic_scan = True
        _log.info(
            "API secure posture ON: security_strict_mode + inbound_semantic_scan "
            "enabled for the server process (set API_STRICT_SECURITY=false to relax)."
        )
        # Denial-of-Wallet / bot-abuse ring (LLM10): the IP-keyed slowapi limit is
        # bypassable by IP rotation; Cloudflare Turnstile is the real gate. Warn
        # loudly if it is silently off while we otherwise claim a hardened posture.
        if not settings.turnstile_secret:
            _log.warning(
                "TURNSTILE_SECRET unset — CAPTCHA is a no-op. The only bot-abuse "
                "control is the IP-keyed 10/min rate limit (defeatable by IP "
                "rotation). Set TURNSTILE_SECRET for any internet-facing deploy."
            )
    else:
        _log.warning(
            "API_STRICT_SECURITY=false — server running fail-OPEN like the CLI. "
            "Not recommended for internet-facing deployments."
        )


@app.on_event("startup")
async def _init_db():
    """Auto-initialize the travel database if it doesn't exist yet."""
    from src.utils.logger import get_logger as _get_logger
    _log = _get_logger("startup")
    db_path = Path(__file__).parent.parent.parent / "data" / "travel_agency.db"
    if not db_path.exists() or db_path.stat().st_size < 1000:
        _log.info("Database missing or empty — running db_init...")
        try:
            from src.utils.db_init import create_travel_db
            create_travel_db()
            _log.info("Database initialized at %s", db_path)
        except Exception as _e:
            _log.error("db_init failed: %s", _e)


@app.on_event("startup")
async def _warm_models():
    import asyncio
    from src.utils.logger import get_logger as _get_logger
    _startup_log = _get_logger("startup")

    def _load():
        t0 = time.perf_counter()
        try:
            from src.services.semantic_cache import warm_embedding_model, embed_text, normalize_query
            warm_embedding_model()
            # Pre-encode strings of varying length so PyTorch JIT warms up
            # across all realistic token-sequence lengths. Without this the first
            # real user query triggers a 3-4 s JIT recompile even after model load.
            _warmup_queries = [
                "trip",
                "plan a trip to paris",
                "I want to plan a 5 day trip to Paris from TLV with a budget of 3000 dollars",
                "plan me a 10 day honeymoon in Tokyo Japan flying from New York JFK budget 8000 dollars including hotels and activities",
            ]
            for q in _warmup_queries:
                embed_text(normalize_query(q))
            _startup_log.info(
                "Embedding model ready. elapsed=%.1fs", time.perf_counter() - t0
            )
        except Exception as exc:
            _startup_log.error("Embedding warm-up failed: %s", exc)

    # Block startup until model is warm — /chat won't be served until ready.
    await asyncio.to_thread(_load)

# ── Health check (required by Railway) ───────────────────────────────────────
@app.get("/")
def health():
    return {"status": "ok", "service": "marco-travel-agent"}

# ── CORS Middleware (Vector 4 — locked down; wildcard + credentials is invalid) ─
# Pin to the known dev origins plus an optional prod origin from settings.
# allow_credentials=True is set now so Stage 2 cookie auth works without a
# second CORS change; it is harmless while no credentials are sent.
_ALLOWED_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]
if settings.frontend_origin:
    _ALLOWED_ORIGINS.append(settings.frontend_origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

# ── Security headers (red-team UI#4 — clickjacking / MIME-sniff / referrer) ────
# The app previously registered ONLY CORS, so the SPA could be framed
# (clickjacking) and responses could be MIME-sniffed. This middleware stamps the
# standard browser-hardening headers on every response. CSP `frame-ancestors
# 'none'` is the modern X-Frame-Options; both are sent for older browsers. HSTS
# is only emitted when cookies are served over HTTPS (cookie_secure) to avoid
# breaking plain-HTTP dev.
@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
        "object-src 'none'",
    )
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )
    if settings.cookie_secure:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response

# ── Request Models ────────────────────────────────────────────────────────────
# ChatRequest / ResumeRequest / RenameRequest are imported from src.api.validation
# (Vector 2 — strict length/type/enum constraints enforced before the graph runs).

# ── POST /auth/session — issue signed HTTP-only cookie (Vector 3) ─────────────
@app.post("/auth/session")
@limiter.limit("5/minute")
def auth_session(request: Request, body: AuthRequest, response: Response):
    """Exchange a Google credential OR a guest flag for a signed, HTTP-only
    session cookie. Every visitor (Google or guest) gets a `sub`; guests get a
    server-minted `guest_<uuid>`. The credential is never echoed back.

    Red-team hardening: rate-limited (5/min, was unlimited → session-exhaustion
    vector) and Turnstile-gated (bot abuse) at the identity-minting boundary.
    Also returns a server-minted `session_id` (red-team 3.2) so the client can
    use an unguessable id instead of choosing its own (squatting defence).
    """
    _verify_captcha(
        request.query_params.get("captcha"),
        _client_ip(request),
    )
    sub = issue_session_cookie(response, credential=body.credential, guest=body.guest)
    return {
        "status": "ok",
        "authenticated": True,
        "guest": sub.startswith("guest_"),
        "session_id": new_session_id(),
    }

# ── Helpers ───────────────────────────────────────────────────────────────────
def _get_db_connection():
    db_path = Path("data/checkpoints.db")
    return sqlite3.connect(str(db_path))

def _deep_sanitize_web(obj: Any) -> Any:
    """Recursively run sanitize_for_web() over every string in a JSON-able value.

    The browser-facing egress guard (LLM05 — Improper Output Handling). The
    6-step CyberAgent perimeter redacts injection *in place*, leaving the
    attacker's surrounding prose intact; for an HTML client that prose can still
    carry an exfil beacon (auto-loading markdown image), a javascript:/data: URI,
    or a raw <script>/<iframe>. output_sanitizer.sanitize_for_web defuses exactly
    those constructs. We apply it server-side so the defence does NOT depend on
    the client's DOMPurify being the only ring (defense-in-depth, not trust the
    edge). Pure regex, no LLM/network — preserves invariant #6.
    """
    if isinstance(obj, str):
        return sanitize_for_web(obj)
    if isinstance(obj, dict):
        return {k: _deep_sanitize_web(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_deep_sanitize_web(v) for v in obj]
    return obj


def _last_ai_content(state) -> str:
    """ מוצא את הודעת ה-AI האמיתית האחרונה כדי שהשאילתה של המשתמש לא תהדהד בחזרה """
    if not state or not hasattr(state, "values"):
        return ""
    vals = state.values

    # The reply string is browser-facing → defuse web-dangerous constructs before
    # it leaves the API (LLM05). Single egress point for every `reply` field.
    def _reply(text) -> str:
        return sanitize_for_web(str(text))

    # במידה וזה קאש נקי, נחזיר את תשובת הקאש
    if str(vals.get("cache_status", "")).lower() == "hit" and vals.get("cache_answer"):
        return _reply(vals.get("cache_answer"))

    messages = vals.get("messages", [])
    if not messages: return ""

    # חיפוש הפוך על ההודעות כדי למצוא את הודעת ה-AI האמיתית האחרונה
    for m in reversed(messages):
        if "AI" in m.__class__.__name__ or getattr(m, "type", "") == "ai":
            return _reply(m.content if hasattr(m, "content") else str(m))

    # גיבוי: מחזיר את התוכן של ההודעה האחרונה אם שום דבר אחר לא נמצא
    last = messages[-1]
    return _reply(last.content if hasattr(last, "content") else str(last))


def _get_planning_query(state) -> str:
    if not state:
        return ""
    vals = state if isinstance(state, dict) else state.values
    return str(vals.get("planning_query") or "")


def _get_cache_matched_query(state) -> str:
    if not state:
        return ""
    vals = state if isinstance(state, dict) else state.values
    # On a miss this is the nearest question in the shared cache: someone else's text.
    if str(vals.get("cache_status", "")).lower() != "hit":
        return ""
    return str(vals.get("cache_matched_query") or "")

# ── POST /chat ────────────────────────────────────────────────────────────────
@app.post("/chat")
@limiter.limit("10/minute")
def chat(request: Request, body: ChatRequest, user_sub: str = Depends(current_user),
         _quota: str = Depends(enforce_owner_quota)):
    import logging
    logger = logging.getLogger(__name__)
    if travel_graph is None:
        raise HTTPException(status_code=503, detail="Graph not loaded — check server logs for startup errors.")

    # Vector 3: session_id arrives in the BODY here, so the path-based
    # require_session_owner dependency doesn't apply — assert ownership manually.
    # Without this, any caller could drive/read another user's thread (IDOR).
    assert_session_owner(body.session_id, user_sub)

    config = {"configurable": {"thread_id": body.session_id}}
    input_state = {
        "messages": [("user", body.message)],
        "total_budget": None,
        "critic_attempts": 0,
        "force_replan": False,
        "hitl_feedback": "",
        "hitl_decision": "",
        "planner_task_results": {},
        "over_budget": False,
    }

    logger.info(f"CHAT_REQUEST: session={body.session_id} msg={body.message[:50]}")

    try:
        travel_graph.invoke(input_state, config=config)
        state = travel_graph.get_state(config)
        
        cache_status = state.values.get('cache_status', 'N/A')
        next_nodes = list(state.next) if state.next else []
        
        logger.info(f"CHAT_RESPONSE: cache_status={cache_status} next_nodes={next_nodes}")
        
        return {
            "status": "success",
            "reply": _last_ai_content(state),
            "hitl": bool(state and state.next),
            "query": _get_planning_query(state),
            "cache_matched_query": _get_cache_matched_query(state),
        }
    except GraphInterrupt:
        state = travel_graph.get_state(config)
        logger.info(f"CHAT_INTERRUPT: GraphInterrupt caught")
        return {
            "status": "success",
            "reply": _last_ai_content(state),
            "hitl": True,
            "query": _get_planning_query(state),
            "cache_matched_query": _get_cache_matched_query(state),
        }
    except Exception as e:
        logger.error(f"CHAT_ERROR: {e}", exc_info=True)
        # Don't leak internal exception text to the client (Finding 5).
        return {"status": "error", "reply": "An internal error occurred while processing your request."}

# ── GET /chat/stream/{session_id} ─────────────────────────────────────────────
@app.get("/chat/stream/{session_id}")
@limiter.limit("10/minute")
def chat_stream(request: Request, session_id: SessionIdPath, message: MessageQuery,
                captcha: CaptchaQuery = None,
                _owner: str = Depends(require_session_owner),
                user_sub: str = Depends(enforce_owner_quota)):
    # Vector 3: require_session_owner enforces that the cookie's `sub` owns this
    # session (claim-on-first-use) BEFORE any work — blocks IDOR on the SSE path.
    # Vector 4: verify the captcha + apply the rate limit at connection
    # establishment, BEFORE any graph/LLM/Serper work begins.
    _verify_captcha(captcha, _client_ip(request))
    config = {"configurable": {"thread_id": session_id}}
    input_state = {
        "messages": [("user", message)],
        "total_budget": None,
        "critic_attempts": 0,
        "force_replan": False,
        "hitl_feedback": "",
        "hitl_decision": "",
        "planner_task_results": {},
        "over_budget": False,
    }

    # UI#6 — bound concurrent SSE streams per identity. Acquire BEFORE the 200
    # response so an over-cap caller gets a clean 429 (not a half-open stream);
    # the generator's finally releases the slot on normal completion AND on the
    # GeneratorExit a client disconnect raises, so a dropped tab cannot leak it.
    _slot = stream_slot(user_sub)
    _slot.__enter__()

    def event_generator():
        req_id = f"{session_id}:{int(_time.time())}"
        set_request(req_id, message)
        _req_start = _time.perf_counter()
        try:
            for chunk in travel_graph.stream(
                input_state,
                config=config,
                stream_mode="updates",
            ):
                for node_name in chunk.keys():
                    payload = json.dumps({"type": "node", "node": node_name})
                    yield f"data: {payload}\n\n"

            record("request.total", (_time.perf_counter() - _req_start) * 1000)
            state = travel_graph.get_state(config)
            hitl = bool(state and state.next)
            reply = _last_ai_content(state)
            yield f"data: {json.dumps({'type': 'done', 'reply': reply, 'hitl': hitl, 'query': _get_planning_query(state), 'cache_matched_query': _get_cache_matched_query(state)})}\n\n"

        except GraphInterrupt:
            record("request.total", (_time.perf_counter() - _req_start) * 1000)
            state = travel_graph.get_state(config)
            reply = _last_ai_content(state)
            yield f"data: {json.dumps({'type': 'done', 'reply': reply, 'hitl': True, 'query': _get_planning_query(state), 'cache_matched_query': _get_cache_matched_query(state)})}\n\n"

        except Exception as e:
            # Don't leak internal exception text to the client (LLM05), matching
            # the /chat and /resume handlers. Log the detail server-side instead.
            import logging
            logging.getLogger(__name__).error("CHAT_STREAM_ERROR: %s", e, exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'reply': 'An internal error occurred while processing your request.'})}\n\n"
        finally:
            # Always release the concurrency slot — normal exit, client disconnect
            # (GeneratorExit), or error. Prevents SSE connection-slot leakage.
            _slot.__exit__(None, None, None)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )

# ── POST /session/{session_id}/resume ─────────────────────────────────────────
@app.post("/session/{session_id}/resume")
@limiter.limit("10/minute")
def resume_session(request: Request, session_id: SessionIdPath, body: ResumeRequest,
                   _owner: str = Depends(require_session_owner),
                   _quota: str = Depends(enforce_owner_quota)):
    # Finding 5: rate-limited — resume drives the graph (LLM/Serper spend), so it
    # belongs with the other budget-spending routes. `request: Request` is the
    # Starlette object slowapi keys on; the validated body is now `body`.
    import logging
    logger = logging.getLogger(__name__)

    config = {"configurable": {"thread_id": session_id}}
    resume_value = {"decision": body.action, "feedback": body.feedback}

    logger.info(f"RESUME_SESSION: session={session_id} action={body.action}")

    # Policy: EVERY user-entered text passes through validate_message. The plan-
    # edit feedback on the resume path bypasses the in-graph `validator` node
    # (Command(resume=...) re-enters at hitl_approval, not at the graph start),
    # so validate it explicitly here before it reaches the planner / Notes LLM.
    if body.feedback and body.feedback.strip():
        from src.agents.validator import validate_message
        verdict = validate_message(body.feedback, is_hitl=True)
        if not verdict.approved:
            logger.info(f"RESUME_SESSION: feedback blocked verdict={verdict.verdict}")
            # Keep the review card open (hitl=True) so the user can re-enter a
            # clean edit; the graph is NOT resumed with the rejected feedback.
            return {"status": "blocked", "reply": verdict.rejection_message, "hitl": True}

    try:
        logger.info(f"RESUME_SESSION: Invoking graph with resume command")
        travel_graph.invoke(Command(resume=resume_value), config=config)
        state = travel_graph.get_state(config)
        reply = _last_ai_content(state) or "Plan updated."
        is_hitl = bool(state and list(state.next))

        logger.info(f"RESUME_SESSION: Graph returned, cache_status={state.values.get('cache_status')}, next={list(state.next) if state.next else []}, hitl={is_hitl}")

        return {"status": "success", "reply": reply, "hitl": is_hitl}

    except GraphInterrupt:
        state = travel_graph.get_state(config)
        logger.info(f"RESUME_SESSION: GraphInterrupt after resume")
        return {"status": "success", "reply": _last_ai_content(state), "hitl": True}

    except Exception as e:
        logger.error(f"RESUME_SESSION: Error {e}", exc_info=True)
        return {"status": "error", "reply": "An internal error occurred while updating the plan."}

# ── GET /session/{session_id}/state ──────────────────────────────────────────
@app.get("/session/{session_id}/state")
def get_state(session_id: SessionIdPath, _owner: str = Depends(require_session_owner)):
    config = {"configurable": {"thread_id": session_id}}
    state = travel_graph.get_state(config)

    if not state:
        return {"values": {}, "next": []}

    raw_values = dict(state.values)
    is_hit = str(raw_values.get("cache_status", "")).lower() == "hit"

    # 1. ניקוי הודעות: מסננים שאילתות כפולות ומערכים פנימיים
    serialized_messages = []
    for m in raw_values.get("messages", []):
        class_name = m.__class__.__name__
        role = "human" if "Human" in class_name else "ai"
        content = m.content if hasattr(m, "content") else str(m)
        
        # אם התוכן לא מתחיל בסוגריים מסולסלים (כדי לסנן הודעות פנימיות של State)
        if content.strip() and not (content.startswith("{") and content.endswith("}")):
            serialized_messages.append({"type": role, "content": content})
            
    # אם זה קאש היט, כדאי שנוסיף את תשובת הקאש כהודעת עוזר (AI) אם היא לא קיימת שם עדיין
    if is_hit and raw_values.get("cache_answer"):
        cache_ans = str(raw_values["cache_answer"])
        if not any(msg["content"] == cache_ans for msg in serialized_messages):
            serialized_messages.append({"type": "ai", "content": cache_ans})

    raw_values["messages"] = serialized_messages

    # 2. פונקציית עזר לחילוץ נתונים רלוונטיים בלבד
    def _extract_component_data(key: str) -> Any:
        res = raw_values.get("planner_task_results", {}).get(key) or \
              raw_values.get("final_plan", {}).get(key) or \
              raw_values.get("planner_structured_results", {}).get(key)
        
        if res:
            if isinstance(res, str):
                try: return json.loads(res)
                except: return res
            return res
            
        # אם זה קאש וחסר נתונים, ננסה לחלץ את הרכיב הנכון מתוך JSON של cache_answer
        if is_hit:
            ans = raw_values.get("cache_answer", "")
            try:
                js = json.loads(ans)
                if isinstance(js, dict) and key in js:
                    return js[key]
            except: pass
        return None

    # נזריק רק את הנתונים הנקיים!
    raw_values["planner_task_results"] = {
        "fetch_flights":           _extract_component_data("fetch_flights"),
        "fetch_hotels":            _extract_component_data("fetch_hotels"),
        "fetch_weather":           _extract_component_data("fetch_weather"),
        "fetch_restaurants":       _extract_component_data("fetch_restaurants"),
        "local_transport_guide":   _extract_component_data("local_transport_guide"),
        "airport_transfer_info":   _extract_component_data("airport_transfer_info"),
        "events_finder":           _extract_component_data("events_finder"),
        "live_currency_conversion":_extract_component_data("live_currency_conversion"),
    }

    # 3. קידוד בטוח — explicit allow-list (Finding 4: state over-exposure).
    # Previously this dumped the ENTIRE state dict, leaking internal/security
    # fields (vetted_field_hashes, circuit_breaker_tripped, hitl_feedback,
    # pending_trip_context, planning_query, …). We now serialize ONLY the fields
    # the React UI actually consumes; anything new added to AgentState stays
    # hidden by default (fail-closed) instead of auto-leaking.
    _PUBLIC_STATE_FIELDS = (
        "messages", "cache_status", "cache_ttl", "cache_matched_query",
        "cache_answer", "planner_task_results", "planner_structured_results",
        "final_plan", "critique_result",
        "awaiting_user_clarification", "planner_status", "trip_context",
        "over_budget", "web_enrichment",
        # LLM10 circuit-breaker signal — safe to expose: bool only, no internals.
        "circuit_breaker_tripped",
        # Live-web indicator — bool, tells UI to show "web sources used" badge.
        "used_web_source",
        # Per-turn security events — list of {type,key,detail,owasp} dicts; no raw
        # attacker content (metadata only), safe to expose to the React UI.
        "security_events",
        # Context enrichment status — string summary of enrichment phase.
        "context_enrichment_status",
    )
    raw_values["cache_matched_query"] = _get_cache_matched_query(raw_values)
    safe_values = {
        k: jsonable_encoder(raw_values[k])
        for k in _PUBLIC_STATE_FIELDS
        if k in raw_values
    }

    # 4. ביקורת (Critic)
    critique = safe_values.get("critique_result", {})
    if critique and isinstance(critique, dict):
        safe_values["critic_results"] = {
            "score":          critique.get("score"),
            "issues":         critique.get("issues", []),
            "suggestions":    critique.get("suggestions", []),
            "time_conflicts": critique.get("time_conflicts", []),  # Task 2.4
        }

    # web_enrichment lives inside final_plan; surface it top-level so the map/UI
    # (which reads agentState.web_enrichment first) gets coordinates/map_url without
    # relying on a fallback. Was a ghost field in the allow-list — never populated.
    _fp = safe_values.get("final_plan")
    if isinstance(_fp, dict) and isinstance(_fp.get("web_enrichment"), dict):
        safe_values["web_enrichment"] = _fp["web_enrichment"]

    safe_values.setdefault("cache_status", "Cache Miss")
    safe_values.setdefault("cache_ttl",    "Live Feed")

    # Browser-facing egress guard (LLM05). Every string the React UI renders —
    # final_plan notes, cache_answer, message bodies, per-tool result text —
    # passes through sanitize_for_web here, server-side, so XSS/exfil defence
    # does not rely on the client's DOMPurify being the only ring.
    safe_values = _deep_sanitize_web(safe_values)

    return {"values": safe_values, "next": list(state.next) if state.next else []}

# ── DEBUG: POST /session/{session_id}/debug-chat ────────────────────────────
@app.post("/session/{session_id}/debug-chat")
@limiter.limit("10/minute")
def debug_chat(request: Request, session_id: SessionIdPath, body: ChatRequest,
               _owner: str = Depends(require_session_owner),
               _quota: str = Depends(enforce_owner_quota)):
    """Debug endpoint: send message, get detailed state info about cache/hitl flow.

    Vector 3: require_session_owner closes the IDOR — the caller can only inspect
    a session they own, so the internal flow details returned here are no longer
    cross-tenant disclosure.
    """
    config = {"configurable": {"thread_id": session_id}}
    input_state = {"messages": [("user", body.message)]}

    import logging
    logger = logging.getLogger(__name__)

    try:
        logger.info(f"DEBUG_CHAT: Starting with message: {body.message[:100]}")
        
        # Invoke graph
        state = travel_graph.invoke(input_state, config=config)
        
        logger.info(f"DEBUG_CHAT: Graph returned:")
        logger.info(f"  cache_status={state.get('cache_status')}")
        logger.info(f"  planner_status={state.get('planner_status')}")
        logger.info(f"  awaiting_hitl_decision={state.get('awaiting_hitl_decision')}")
        
        # Get state again
        state2 = travel_graph.get_state(config)
        logger.info(f"DEBUG_CHAT: get_state returned:")
        logger.info(f"  next={list(state2.next) if state2.next else []}")
        
        return {
            "status": "success",
            "reply": _last_ai_content(state2),
            "debug": {
                "cache_status": str(state.get("cache_status", "")),
                "planner_status": str(state.get("planner_status", "")),
                "next_nodes": list(state2.next) if state2.next else [],
                "msg_count": len(state.get("messages", [])),
            }
        }
    except Exception as e:
        logger.error(f"DEBUG_CHAT: Error {e}", exc_info=True)
        return {"status": "error", "reply": "An internal error occurred."}

# ── GET /sessions — scoped to the authenticated user (Vector 3) ──────────────
@app.get("/sessions")
def get_sessions(user_sub: str = Depends(current_user)):
    # Returns ONLY the caller's owned sessions — no longer leaks every thread_id.
    try:
        return {"sessions": list_owned_sessions(user_sub)}
    except Exception:
        return {"sessions": []}

# ── DELETE /session/{session_id} — owner only (Vector 3) ─────────────────────
@app.delete("/session/{session_id}")
def delete_session(session_id: SessionIdPath,
                   user_sub: str = Depends(require_session_owner)):
    try:
        # LangGraph checkpoints live in settings.checkpoints_db_path, NOT in the
        # auth DB (data/checkpoints.db).  Using the wrong path caused a 500 on
        # every delete because the 'checkpoints' table didn't exist there.
        lg_conn = sqlite3.connect(str(settings.checkpoints_db_path))
        try:
            lg_cursor = lg_conn.cursor()
            lg_cursor.execute("DELETE FROM checkpoints WHERE thread_id = ?", (session_id,))
            lg_cursor.execute("DELETE FROM writes WHERE thread_id = ?", (session_id,))
            lg_conn.commit()
        finally:
            lg_conn.close()
        delete_owned_session(session_id, user_sub)
        return {"status": "success", "message": f"Session {session_id} successfully purged."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database Purge Failed: {str(e)}")

# ── DELETE /sessions — wipes ONLY the caller's own sessions (Vector 3) ────────
@app.delete("/sessions")
def clear_all_sessions(user_sub: str = Depends(current_user)):
    try:
        owned = list_owned_sessions(user_sub)
        lg_conn = sqlite3.connect(str(settings.checkpoints_db_path))
        try:
            lg_cursor = lg_conn.cursor()
            for sid in owned:
                lg_cursor.execute("DELETE FROM checkpoints WHERE thread_id = ?", (sid,))
                lg_cursor.execute("DELETE FROM writes WHERE thread_id = ?", (sid,))
            lg_conn.commit()
        finally:
            lg_conn.close()
        for sid in owned:
            delete_owned_session(sid, user_sub)
        return {"status": "success", "message": f"Cleared {len(owned)} of your sessions."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Purge Failed: {str(e)}")
    
# ── GET /logs/stream — SSE live log tail ─────────────────────────────────────
_LOG_FILE = Path(__file__).parent.parent.parent / "logs" / "travel_agent.log"

@app.get("/logs/stream")
def stream_logs(_admin: str = Depends(require_admin)):
    """
    Server-Sent Events endpoint that tails travel_agent.log in real time.
    Each event is a JSON object: { level, name, message, time }

    Issue #1: the log file is ADMIN-ONLY. `travel_agent.log` is a single
    process-wide file written by every module (chat handlers, CyberAgent, api_auth
    security events, …), so it carries every user's message snippets, session ids,
    and security telemetry. Access is now gated by `require_admin` (the signed `adm`
    claim stamped at Google sign-in for a configured admin account) — guests and
    ordinary users get 403. The authorized admin sees the full operational stream.
    """
    def _tail():
        _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        _LOG_FILE.touch(exist_ok=True)

        with open(_LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            # Send last 50 lines as history first
            lines = f.readlines()
            for line in lines[-50:]:
                parsed = _parse_log_line(line)
                if parsed:
                    yield f"data: {json.dumps(parsed)}\n\n"

            # Then tail for new lines
            while True:
                line = f.readline()
                if line:
                    parsed = _parse_log_line(line)
                    if parsed:
                        yield f"data: {json.dumps(parsed)}\n\n"
                else:
                    yield ": keep-alive\n\n"
                    time.sleep(0.3)

    return StreamingResponse(
        _tail(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _parse_log_line(line: str) -> Optional[dict]:
    """Parse a log line into structured JSON. Format: HH:MM:SS | LEVEL | name | message"""
    line = line.rstrip()
    if not line:
        return None
    parts = line.split(" | ", 3)
    if len(parts) == 4:
        return {"time": parts[0], "level": parts[1].strip(), "name": parts[2].strip(), "message": parts[3]}
    return {"time": "", "level": "INFO", "name": "log", "message": line}


# ── PATCH /session/{session_id} ──────────────────────────────────────────────
@app.patch("/session/{session_id}")
async def update_session_name(session_id: SessionIdPath, data: RenameRequest,
                              _owner: str = Depends(require_session_owner)):
    try:
        new_name = data.name
        # כאן אתה צריך להוסיף לוגיקה ששומרת את השם החדש ב-DB אם אתה רוצה שהוא יישמר לצמיתות.
        # אם אין לך טבלה לשמות, אפשר פשוט להחזיר הצלחה:
        return {"status": "success", "message": f"Session {session_id} renamed to {new_name}"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Update Failed: {str(e)}")

# ── POST /api/validate — frontend security gate ───────────────────────────────
# Called by the React onboarding wizard and chat input BEFORE a message is sent
# to the graph. Runs the full validator.py pipeline (regex → vector → LLM).
# Returns { approved: bool, rejection_message: str | null } — lightweight, fast.
from pydantic import BaseModel as _BaseModel

class _ValidateRequest(_BaseModel):
    text: str = ""

@app.post("/api/validate")
@limiter.limit("60/minute")
def api_validate(request: Request, body: _ValidateRequest, _user: str = Depends(current_user)):
    from src.agents.validator import validate_message
    text = (body.text or "").strip()
    if not text:
        return {"approved": True, "rejection_message": None}
    if len(text) > 4096:
        return {"approved": False, "rejection_message": "Input too long."}
    try:
        result = validate_message(text, is_hitl=False)
        return {
            "approved": result.approved,
            "rejection_message": None if result.approved else (result.rejection_message or "That message cannot be sent."),
        }
    except Exception:
        # Fail open on validator error — backend graph validator will still run.
        return {"approved": True, "rejection_message": None}

# ── POST /api/extract-trip — LLM field extraction for onboarding wizard ───────
class _ExtractRequest(_BaseModel):
    text: str = ""

_EXTRACT_SYSTEM = """\
You are a structured travel-data extractor. Given a user message, extract every trip detail explicitly mentioned.
Return ONLY a valid JSON object with these keys (use null for anything not mentioned):
{
  "destination": "<city name or null>",
  "duration":    "<e.g. '5 days', '2 weeks', or null>",
  "departure":   "<departure city or airport code, or null>",
  "budget":      "<e.g. '$3,000' or null>",
  "travelers":   "<e.g. 'Solo (1)', 'Couple (2)', '3 people', or null>",
  "passport":    "<nationality, e.g. 'Israeli', 'American', or null>",
  "preferences": "<any stated preferences or null>"
}
Rules:
- Do NOT infer or guess — only extract what the user explicitly stated.
- Normalise budget to "$X,XXX" format if a number is given.
- Normalise duration to "N days" or "N weeks".
- If the user mentions a number of people without a label, use "N people".
- Return raw JSON with no markdown, no explanation.
"""

@app.post("/api/extract-trip")
@limiter.limit("30/minute")
def api_extract_trip(request: Request, body: _ExtractRequest, _user: str = Depends(current_user)):
    text = (body.text or "").strip()
    if not text:
        return {}
    if len(text) > 500:
        return {}
    try:
        from src.agents.validator import _get_groq_model
        model = _get_groq_model()
        if model is None:
            return {}
        # Use a slightly higher token budget for JSON output
        from langchain_groq import ChatGroq
        extractor = ChatGroq(
            model="llama-3.1-8b-instant",
            temperature=0,
            max_tokens=300,
            timeout=6,
        )
        from langchain_core.messages import SystemMessage, HumanMessage
        resp = extractor.invoke([
            SystemMessage(content=_EXTRACT_SYSTEM),
            HumanMessage(content=text),
        ])
        import json as _json
        raw = (resp.content or "").strip()
        # Strip accidental markdown fences
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        parsed = _json.loads(raw)
        # Keep only expected keys, drop nulls
        allowed = {"destination","duration","departure","budget","travelers","passport","preferences"}
        return {k: v for k, v in parsed.items() if k in allowed and v not in (None, "", "null")}
    except Exception as e:
        logger.warning("extract_trip. error=%s", e)
        return {}

# ── GET /api/scorecard — session security telemetry ──────────────────────────
# Returns the live SecurityScorecard counters for the current process.
# Authenticated users see the session-scoped threat counts; no session-id param
# because the scorecard is process-wide (one server = one scorecard instance).
@app.get("/api/scorecard")
async def api_scorecard(_user: str = Depends(current_user)):
    from src.services.security_scorecard import scorecard, _COUNTER_META
    snap = scorecard.snapshot()
    # Shape: { counters: [{key, label, owasp, count}], total: int }
    counters = []
    for key, count in snap.items():
        label, owasp = _COUNTER_META.get(key, (key, ""))
        counters.append({"key": key, "label": label, "owasp": owasp, "count": count})
    return {"counters": counters, "total": scorecard.total()}