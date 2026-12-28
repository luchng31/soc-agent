"""Runtime configuration for the target stack.

Settings are resolved once from the environment into one explicit object so
the API, worker and migration job resolve the same PostgreSQL, Neo4j, Redis,
MinIO and OPA endpoints; the SQLite research mirror keeps local contract
tests dependency-free.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if not raw:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    raw = _env(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _csv(name: str, default: str) -> tuple[str, ...]:
    raw = _env(name, default)
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _hash_password(password: str) -> tuple[bytes, bytes]:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 200_000
    )
    return salt, digest


def _verify_password(
    username: str, password: str, expected_user: str, salt: bytes, digest: bytes
) -> bool:
    if not expected_user or not digest:
        return False
    if not hmac.compare_digest(username.strip(), expected_user):
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 200_000
    )
    return hmac.compare_digest(candidate, digest)


_HUMAN_ROLES = frozenset({"analyst", "approver", "admin", "service"})


def _parse_human_users(
    raw: str,
) -> tuple[tuple[str, bytes, bytes, str], ...]:
    if not raw.strip():
        return ()
    try:
        entries = json.loads(raw)
    except (TypeError, ValueError):
        return ()
    if not isinstance(entries, list):
        return ()
    users: list[tuple[str, bytes, bytes, str]] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        username = str(entry.get("username") or "").strip()
        password = str(entry.get("password") or "")
        role = str(entry.get("role") or "analyst").strip().lower()
        if not username or not password or username in seen:
            continue
        if role not in _HUMAN_ROLES:
            role = "analyst"
        seen.add(username)
        salt, digest = _hash_password(password)
        users.append((username, salt, digest, role))
    return tuple(users)


@dataclass(frozen=True)
class Settings:
    """All runtime knobs in one immutable object.

    Secrets have no defaults: an unset token or password disables that
    credential instead of falling back to a published value.  Compose
    overrides every endpoint and turns the external services on.
    """

    app_name: str = "soc-agent target stack"
    version: str = "0.6.0"
    env: str = "dev"
    host: str = "0.0.0.0"
    port: int = 8080
    log_level: str = "info"

    db_url: str = ""
    db_path: str = "var/soc.db"

    auth_mode: str = "password"  # password | static | jwt | oidc | hybrid
    human_username: str = ""
    human_password_salt: bytes = b""
    human_password_hash: bytes = b""
    human_users: tuple[tuple[str, bytes, bytes, str], ...] = ()
    super_username: str = ""
    super_password_salt: bytes = b""
    super_password_hash: bytes = b""
    analyst_token: str = ""
    approver_token: str = ""
    admin_token: str = ""
    service_token: str = ""
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = ""
    jwt_audience: str = ""

    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = ""
    oidc_client_id: str = ""
    oidc_role_claim: str = "roles"
    oidc_role_map: str = "{}"
    oidc_algorithm: str = "RS256"
    oidc_hs256_secret: str = ""

    session_secret: str = ""
    session_ttl_seconds: int = 8 * 3600
    session_cookie_secure: bool = True
    rate_limit_per_minute: int = 120
    rate_limit_login_per_minute: int = 10

    cors_origins: tuple[str, ...] = field(default_factory=tuple)

    execution_mode: str = "gateway"
    execution_gateway_url: str = ""
    execution_gateway_token: str = ""
    execution_gateway_hmac_secret: str = ""
    execution_gateway_timeout: float = 5.0

    retention_enabled: bool = False
    retention_closed_case_days: int = 90
    retention_tool_error_days: int = 30
    retention_batch_size: int = 500

    neo4j_enabled: bool = False
    neo4j_uri: str = "bolt://127.0.0.1:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""
    neo4j_database: str = "neo4j"

    redis_enabled: bool = False
    redis_url: str = "redis://127.0.0.1:6379/0"
    queue_stream: str = "soc:investigations"
    queue_group: str = "soc-workers"
    # SOC_QUEUE_CONSUMER unset makes from_env generate a unique per-process id;
    # this static default only applies to direct construction (tests).
    queue_consumer: str = "worker-1"
    queue_dlq_stream: str = "soc:investigations:dead"
    queue_max_attempts: int = 3
    # Must exceed the longest single job (one LLM call, llm_timeout) so a live
    # job is never reclaimed and re-run while still executing.
    queue_reclaim_idle_ms: int = 180_000
    worker_heartbeat_key: str = "soc:worker:heartbeat"
    worker_heartbeat_ttl: int = 30

    minio_enabled: bool = False
    minio_endpoint: str = "127.0.0.1:9000"
    minio_access_key: str = "soc-agent"
    minio_secret_key: str = ""
    minio_secure: bool = False
    minio_bucket: str = "soc-raw"
    minio_report_bucket: str = "soc-reports"

    opa_enabled: bool = False
    opa_url: str = "http://127.0.0.1:8181"
    opa_decision_path: str = "soc/authz/decision"
    opa_timeout: float = 3.0

    auto_investigation: bool = False
    seed_demo: bool = False
    loghub_url: str = ""
    max_request_body: int = 2 * 1024 * 1024

    llm_base_url: str = "https://api.deepseek.com/v1"
    llm_api_key: str = ""
    llm_model: str = "deepseek-chat"
    llm_temperature: float = 0.1
    llm_timeout: float = 120.0
    llm_max_tokens: int = 2048
    llm_json_mode: bool = True

    agent_max_steps: int = 8
    agent_max_tool_calls: int = 6
    agent_max_tokens: int = 16000
    agent_max_wall_clock: int = 120
    agent_max_reinvestigations: int = 1

    def verify_human_password(self, username: str, password: str) -> bool:
        return self.human_identity(username, password) is not None

    def human_identity(
        self, username: str, password: str
    ) -> tuple[str, str] | None:
        for user, salt, digest, role in self.human_users:
            if _verify_password(username, password, user, salt, digest):
                return user, role
        if _verify_password(
            username,
            password,
            self.human_username,
            self.human_password_salt,
            self.human_password_hash,
        ):
            return self.human_username, "analyst"
        return None

    def verify_super_password(self, username: str, password: str) -> bool:
        return _verify_password(
            username,
            password,
            self.super_username,
            self.super_password_salt,
            self.super_password_hash,
        )

    @classmethod
    def from_env(cls) -> "Settings":
        human_username = _env("SOC_HUMAN_USERNAME")
        human_password = os.environ.get("SOC_HUMAN_PASSWORD", "")
        if human_username and human_password:
            human_password_salt, human_password_hash = _hash_password(
                human_password
            )
        else:
            human_password_salt = b""
            human_password_hash = b""
        human_users = _parse_human_users(_env("SOC_HUMAN_USERS_JSON"))
        super_username = _env("SOC_SUPER_USERNAME")
        super_password = os.environ.get("SOC_SUPER_PASSWORD", "")
        if super_username and super_password:
            super_password_salt, super_password_hash = _hash_password(
                super_password
            )
        else:
            super_password_salt = b""
            super_password_hash = b""
        llm_timeout = _float("SOC_LLM_TIMEOUT", 120.0)
        return cls(
            app_name=_env("SOC_APP_NAME", "soc-agent target stack"),
            version=_env("SOC_APP_VERSION", "0.6.0"),
            env=_env("SOC_ENV", _env("APP_ENV", "dev")),
            host=_env("SOC_HOST", "0.0.0.0"),
            port=_int("SOC_PORT", 8080),
            log_level=_env("SOC_LOG_LEVEL", "info"),
            db_url=_env("SOC_DB_URL"),
            db_path=_env("SOC_DB_PATH", "var/soc.db"),
            auth_mode=_env("SOC_AUTH_MODE", "password").lower(),
            human_username=human_username,
            human_password_salt=human_password_salt,
            human_password_hash=human_password_hash,
            human_users=human_users,
            super_username=super_username,
            super_password_salt=super_password_salt,
            super_password_hash=super_password_hash,
            analyst_token=_env("SOC_ANALYST_TOKEN"),
            approver_token=_env("SOC_APPROVER_TOKEN"),
            admin_token=_env("SOC_ADMIN_TOKEN"),
            service_token=_env("SOC_SERVICE_TOKEN"),
            jwt_secret=_env("SOC_JWT_SECRET"),
            jwt_algorithm=_env("SOC_JWT_ALGORITHM", "HS256"),
            jwt_issuer=_env("SOC_JWT_ISSUER"),
            jwt_audience=_env("SOC_JWT_AUDIENCE"),
            oidc_issuer=_env("SOC_OIDC_ISSUER"),
            oidc_audience=_env("SOC_OIDC_AUDIENCE"),
            oidc_jwks_url=_env("SOC_OIDC_JWKS_URL"),
            oidc_client_id=_env("SOC_OIDC_CLIENT_ID"),
            oidc_role_claim=_env("SOC_OIDC_ROLE_CLAIM", "roles"),
            oidc_role_map=_env("SOC_OIDC_ROLE_MAP", "{}"),
            oidc_algorithm=_env("SOC_OIDC_ALGORITHM", "RS256"),
            oidc_hs256_secret=_env("SOC_OIDC_HS256_SECRET"),
            session_secret=_env("SOC_SESSION_SECRET"),
            session_ttl_seconds=_int("SOC_SESSION_TTL_SECONDS", 8 * 3600),
            session_cookie_secure=_bool("SOC_SESSION_COOKIE_SECURE", True),
            rate_limit_per_minute=_int("SOC_RATE_LIMIT_PER_MINUTE", 120),
            rate_limit_login_per_minute=_int(
                "SOC_RATE_LIMIT_LOGIN_PER_MINUTE", 10
            ),
            cors_origins=_csv("SOC_CORS_ORIGINS", ""),
            execution_mode=_env("SOC_EXECUTION_MODE", "gateway").lower(),
            execution_gateway_url=_env("SOC_EXECUTION_GATEWAY_URL"),
            execution_gateway_token=_env("SOC_EXECUTION_GATEWAY_TOKEN"),
            execution_gateway_hmac_secret=_env(
                "SOC_EXECUTION_GATEWAY_HMAC_SECRET"
            ),
            execution_gateway_timeout=_float(
                "SOC_EXECUTION_GATEWAY_TIMEOUT", 5.0
            ),
            retention_enabled=_bool("SOC_RETENTION_ENABLED", False),
            retention_closed_case_days=_int(
                "SOC_RETENTION_CLOSED_CASE_DAYS", 90
            ),
            retention_tool_error_days=_int(
                "SOC_RETENTION_TOOL_ERROR_DAYS", 30
            ),
            retention_batch_size=_int("SOC_RETENTION_BATCH_SIZE", 500),
            neo4j_enabled=_bool("SOC_NEO4J_ENABLED", False),
            neo4j_uri=_env("SOC_NEO4J_URI", "bolt://127.0.0.1:7687"),
            neo4j_user=_env("SOC_NEO4J_USER", "neo4j"),
            neo4j_password=_env("SOC_NEO4J_PASSWORD"),
            neo4j_database=_env("SOC_NEO4J_DATABASE", "neo4j"),
            redis_enabled=_bool("SOC_REDIS_ENABLED", False),
            redis_url=_env("SOC_REDIS_URL", "redis://127.0.0.1:6379/0"),
            queue_stream=_env("SOC_QUEUE_STREAM", "soc:investigations"),
            queue_group=_env("SOC_QUEUE_GROUP", "soc-workers"),
            queue_consumer=_env("SOC_QUEUE_CONSUMER")
            or f"worker-{socket.gethostname()}-{secrets.token_hex(3)}",
            queue_dlq_stream=_env(
                "SOC_QUEUE_DLQ_STREAM", "soc:investigations:dead"
            ),
            queue_max_attempts=_int("SOC_QUEUE_MAX_ATTEMPTS", 3),
            queue_reclaim_idle_ms=_int(
                "SOC_QUEUE_RECLAIM_IDLE_MS", int(llm_timeout * 1000) + 60_000
            ),
            worker_heartbeat_key=_env(
                "SOC_WORKER_HEARTBEAT_KEY", "soc:worker:heartbeat"
            ),
            worker_heartbeat_ttl=_int("SOC_WORKER_HEARTBEAT_TTL", 30),
            minio_enabled=_bool("SOC_MINIO_ENABLED", False),
            minio_endpoint=_env("SOC_MINIO_ENDPOINT", "127.0.0.1:9000"),
            minio_access_key=_env("SOC_MINIO_ACCESS_KEY", "soc-agent"),
            minio_secret_key=_env("SOC_MINIO_SECRET_KEY"),
            minio_secure=_bool("SOC_MINIO_SECURE", False),
            minio_bucket=_env("SOC_MINIO_BUCKET", "soc-raw"),
            minio_report_bucket=_env("SOC_MINIO_REPORT_BUCKET", "soc-reports"),
            opa_enabled=_bool("SOC_OPA_ENABLED", False),
            opa_url=_env("SOC_OPA_URL", "http://127.0.0.1:8181"),
            opa_decision_path=_env("SOC_OPA_DECISION_PATH", "soc/authz/decision"),
            opa_timeout=_float("SOC_OPA_TIMEOUT", 3.0),
            auto_investigation=_bool("SOC_INVESTIGATION_AUTO", False),
            seed_demo=_bool("SOC_SEED_DEMO", False),
            loghub_url=_env("SOC_LOGHUB_URL"),
            max_request_body=_int("SOC_MAX_REQUEST_BODY", 2 * 1024 * 1024),
            llm_base_url=_env("SOC_LLM_BASE_URL", "https://api.deepseek.com/v1"),
            llm_api_key=_env("SOC_LLM_API_KEY"),
            llm_model=_env("SOC_LLM_MODEL", "deepseek-chat"),
            llm_temperature=_float("SOC_LLM_TEMPERATURE", 0.1),
            llm_timeout=llm_timeout,
            llm_max_tokens=_int("SOC_LLM_MAX_TOKENS", 2048),
            llm_json_mode=_bool("SOC_LLM_JSON_MODE", True),
            agent_max_steps=_int("SOC_AGENT_MAX_STEPS", 8),
            agent_max_tool_calls=_int("SOC_AGENT_MAX_TOOL_CALLS", 6),
            agent_max_tokens=_int("SOC_AGENT_MAX_TOKENS", 16000),
            agent_max_wall_clock=_int("SOC_AGENT_MAX_WALL_CLOCK", 120),
            agent_max_reinvestigations=_int(
                "SOC_AGENT_MAX_REINVESTIGATIONS", 1
            ),
        )

    @property
    def db_target(self) -> str | Path:
        if self.db_url:
            return self.db_url
        return Path(self.db_path)

    @property
    def cors_origin_list(self) -> list[str]:
        return list(self.cors_origins)

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer or self.oidc_jwks_url or self.oidc_hs256_secret)


def load_settings() -> Settings:
    return Settings.from_env()
