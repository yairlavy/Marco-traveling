"""
Application settings — single source of truth for all configuration.

All env vars, thresholds, model names, and DB paths live here.
Other modules import from this module instead of calling os.getenv() directly.

Usage:
    from src.config.settings import settings

    api_key = settings.groq_api_key
    threshold = settings.cache_hit_threshold

Startup validation:
    Call settings.validate_startup() in run.py before the first user request.
    It raises ConfigurationError with a clear message listing every missing key.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ConfigurationError(RuntimeError):
    """Raised when required environment variables are missing at startup."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ── LLM provider ─────────────────────────────────────────────────────────
    llm_provider: str = "gemini"
    llm_model: Optional[str] = None

    groq_api_key: Optional[str] = None
    google_api_key: Optional[str] = None

    # ── Optional web API keys (all have graceful fallbacks) ──────────────────
    opencage_api_key: Optional[str] = None
    ticketmaster_api_key: Optional[str] = None
    exchangerate_api_key: Optional[str] = None
    tavily_api_key: Optional[str] = None
    serper_api_key: Optional[str] = None

    lakera_api_key: Optional[str] = None
    google_safe_browsing_key: Optional[str] = None

    # Wall-clock timeout for the optional Lakera Guard v2 outbound injection call.
    # Kept short so a slow/unreachable external security API never stalls dispatch
    # (the compiled-regex fallback always runs on timeout).
    lakera_timeout_seconds: float = 3.0

    # ── Security hardening toggles (defaults preserve current behaviour) ──────
    # When True, inbound web-tool results are also scored against the vector_guard
    # attack corpus to catch paraphrased instruction-override injection that the
    # regex sets miss. Adds ~50 ms per scanned free-text result; off by default.
    inbound_semantic_scan: bool = False
    # When True, optional security APIs fail CLOSED if their key is absent:
    # missing Safe Browsing key → all URLs in web content are blocked rather than
    # passed through. Intended for internet-facing deployments. Off by default so
    # the local CLI behaves exactly as today (fail-open).
    security_strict_mode: bool = False

    # API-only secure posture. The FastAPI server is the internet-facing surface,
    # so it opts INTO the fail-closed hardening (security_strict_mode +
    # inbound_semantic_scan) at startup regardless of the two global defaults
    # above — those stay False so the local CLI keeps its fail-open behaviour
    # (SECURITY.md §9). Set API_STRICT_SECURITY=false to run the server with the
    # same relaxed posture as the CLI (e.g. local API debugging without keys).
    api_strict_security: bool = True

    # ── API edge abuse controls (red-team: session exhaustion / DoW) ─────────
    # Max concurrently-owned sessions per identity (owner_sub). On the (cap+1)th
    # claim the OLDEST owned session (+ its LangGraph checkpoint) is evicted, so
    # one attacker can no longer create unbounded sessions (memory exhaustion).
    max_sessions_per_owner: int = 10
    # Per-identity daily turn budget — the cross-turn Denial-of-Wallet backstop
    # the per-turn circuit breaker (#31) does not provide. Each /chat,
    # /chat/stream, /resume call is one turn; over budget → HTTP 429.
    max_turns_per_day: int = 200
    # Per-identity short-window rate (requests/minute), keyed on the signed
    # cookie `sub` — so IP rotation behind a proxy/VPN does not multiply the
    # budget (the slowapi limit is IP-keyed and remains as a second ring).
    owner_rate_per_minute: int = 20
    # Max concurrent SSE streams per identity (connection-leak / fan-out bound).
    max_concurrent_streams_per_owner: int = 4

    # ── Observability (LangSmith) ─────────────────────────────────────────────
    # Set LANGSMITH_API_KEY and LANGSMITH_TRACING=true to enable tracing.
    langsmith_api_key: Optional[str] = None
    langsmith_tracing: bool = False
    langsmith_project: str = "marco-travel-planner"

    # ── Semantic cache ────────────────────────────────────────────────────────
    cache_hit_threshold: float = 0.85
    cache_ttl_days_db: int = 30
    cache_ttl_days_web: int = 3
    cache_max_ttl_days: int = 365
    embedding_model_name: str = "sentence-transformers/all-MiniLM-L6-v2"

    # ── Graph / planner limits ────────────────────────────────────────────────
    max_tool_calls: int = 8
    max_critic_attempts: int = 2
    max_hitl_edit_attempts: int = 5
    enrichment_timeout_seconds: float = 10.0
    planner_timeout_seconds: float = 150.0
    # Per-agent wall-clock cap on a single Tier 2 web ReAct agent. Because the
    # web tier runs via asyncio.gather, the slowest agent sets wave latency; this
    # bounds the tail so one stalled agent (slow LLM/Tavily/rate-limit backoff)
    # can't drag the whole request. On timeout the agent is skipped and the plan
    # proceeds on DB + static fallback data.
    web_agent_timeout_seconds: float = 22.0

    # Unbounded-consumption circuit breaker (Task 1.9 / LLM10). Hard cap on the
    # number of WebSupervisor dispatch rounds a single turn may trigger before the
    # supervisor halts and the planner proceeds on partial data. A healthy
    # critic-replan loop (capped at max_critic_attempts) reaches ~3 rounds, so the
    # default of 5 leaves headroom while still halting a runaway agent loop.
    max_agent_iterations: int = 5

    # ── Demo mode — set DEMO_MODE=true in .env for fast, reliable presentations ─
    # Skips slow live web agents; all results come from the local DB (instant).
    demo_mode: bool = False

    # ── API security (Stage 1 hardening — Vector 4) ──────────────────────────
    # Extra CORS origin for a deployed frontend (e.g. https://app.example.com).
    # Dev origins (localhost:5173) are always allowed; this adds the prod origin.
    frontend_origin: Optional[str] = None
    # Cloudflare Turnstile secret. When unset, the backend captcha check is a
    # no-op (local/dev) — set it (with VITE_TURNSTILE_SITE_KEY on the frontend)
    # to enforce CAPTCHA on the chat routes.
    turnstile_secret: Optional[str] = None
    # Set by Railway itself. When present, X-Real-IP from its edge is the client IP.
    railway_environment_name: Optional[str] = None

    # ── Session cookie auth (Stage 2 — Vector 3 IDOR) ────────────────────────
    # Secret used to SIGN the HTTP-only session cookie (itsdangerous). MUST be
    # overridden in production via SESSION_COOKIE_SECRET — the default is for dev
    # only and provides no real protection if leaked.
    session_cookie_secret: str = "dev-insecure-change-me"
    # SameSite/Secure are environment-dependent:
    #   • Same-site dev (frontend localhost:5173 → API localhost:8000) → "lax",
    #     cookie_secure=False (HTTP is fine because it is same-site).
    #   • Cross-site prod (different domains) → "none" + cookie_secure=True,
    #     which the browser only accepts over HTTPS.
    cookie_samesite: str = "lax"
    cookie_secure: bool = False
    cookie_max_age_seconds: int = 60 * 60 * 24 * 7  # 7 days

    # Admin allow-list (issue #1 — log access). Comma-separated Google account emails
    # that are granted admin (currently: server log stream access). Verified
    # server-side at Google sign-in and stamped into the signed cookie. A guest (no
    # Google credential) can NEVER be admin. Empty ⇒ no one is admin (logs locked).
    admin_emails: str = ""

    # ── Tamper-evident security audit log (T8 — Repudiation & Untraceability) ─
    # When True, every neutralized security event is appended to an HMAC
    # hash-chained SQLite table (security_audit.db) so the trail is immutable and
    # forgery-evident. The HMAC key signs each row; override it in production.
    security_audit_log: bool = True
    audit_hmac_key: str = "dev-audit-key-change-me"

    # ── DB paths (resolved at import time) ───────────────────────────────────
    cache_dir: Path = Path.home() / ".cache" / "travel-agent"

    @property
    def checkpoints_db_path(self) -> Path:
        return self.cache_dir / "checkpoints.db"

    @property
    def semantic_cache_db_path(self) -> Path:
        return self.cache_dir / "semantic_cache.db"

    @property
    def travel_db_path(self) -> Path:
        return Path(__file__).parent.parent.parent / "data" / "travel_agency.db"

    # ── Derived model name ────────────────────────────────────────────────────
    @property
    def resolved_model_name(self) -> str:
        if self.llm_model:
            return self.llm_model
        defaults = {
            "groq": "llama-3.1-8b-instant",
            "gemini": "gemini-2.5-flash",
        }
        return defaults.get(self.llm_provider.lower(), "gemini-2.5-flash")

    # ── Validators ────────────────────────────────────────────────────────────
    @field_validator("llm_provider")
    @classmethod
    def _validate_provider(cls, v: str) -> str:
        v = v.lower()
        if v not in ("groq", "gemini"):
            raise ValueError(f"llm_provider must be 'groq' or 'gemini', got '{v}'")
        return v

    @field_validator("cache_hit_threshold")
    @classmethod
    def _validate_threshold(cls, v: float) -> float:
        if not (0.0 < v <= 1.0):
            raise ValueError(f"cache_hit_threshold must be between 0 and 1, got {v}")
        return v

    # ── Startup check ─────────────────────────────────────────────────────────
    def validate_startup(self) -> None:
        """
        Raise ConfigurationError if any required keys are absent.

        Call this once in run.py before the graph starts.
        Web API keys are optional — their absence is noted as warnings, not errors.
        """
        missing: list[str] = []

        if self.llm_provider == "groq" and not self.groq_api_key:
            missing.append("GROQ_API_KEY (required when LLM_PROVIDER=groq)")
        if self.llm_provider == "gemini" and not self.google_api_key:
            missing.append("GOOGLE_API_KEY (required when LLM_PROVIDER=gemini)")

        if self.session_cookie_secret == "dev-insecure-change-me":
            missing.append(
                "SESSION_COOKIE_SECRET (default is insecure — run: "
                "python3 -c \"import secrets; print(secrets.token_hex(32))\" "
                "and set the result in .env)"
            )

        if missing:
            raise ConfigurationError(
                "Missing required environment variables:\n"
                + "\n".join(f"  • {m}" for m in missing)
                + "\n\nCreate a .env file in the project root and set the above keys."
            )

        optional_warnings: list[str] = []
        for key, label in [
            (self.opencage_api_key, "OPENCAGE_API_KEY"),
            (self.ticketmaster_api_key, "TICKETMASTER_API_KEY"),
            (self.exchangerate_api_key, "EXCHANGERATE_API_KEY"),
            (self.tavily_api_key, "TAVILY_API_KEY"),
        ]:
            if not key or key.startswith("your_"):
                optional_warnings.append(label)

        if optional_warnings:
            from src.utils.logger import get_logger
            _log = get_logger("settings")
            _log.info(
                "Optional web API keys not configured (static fallbacks active): %s",
                ", ".join(optional_warnings),
            )

    def configure_tracing(self) -> bool:
        """
        Enable LangSmith tracing when LANGSMITH_TRACING=true and a key is set.

        Sets the LangChain environment variables that the SDK checks at runtime.
        Returns True if tracing was enabled, False otherwise.
        Call once in run.py after validate_startup().
        """
        import os as _os
        if not self.langsmith_tracing or not self.langsmith_api_key:
            return False

        _os.environ["LANGCHAIN_TRACING_V2"] = "true"
        _os.environ["LANGCHAIN_API_KEY"] = self.langsmith_api_key
        _os.environ["LANGCHAIN_PROJECT"] = self.langsmith_project

        from src.utils.logger import get_logger
        get_logger("settings").info(
            "tracing. provider=langsmith project=%s enabled=True",
            self.langsmith_project,
        )
        return True


# Module-level singleton — import this everywhere instead of re-instantiating.
settings = Settings()
