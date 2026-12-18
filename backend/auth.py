"""
Aegis authentication.

Accounts live in a local SQLite file, so no database server is needed.
`AuthMiddleware` guards every HTTP route and WebSocket except the few listed in
PUBLIC_PATHS, so a newly added endpoint is protected by default.

Forgotten password:
    python -m backend.auth reset-password you@example.com
"""

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

import jwt
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.requests import HTTPConnection

logger = logging.getLogger(__name__)

COOKIE_NAME = "aegis_session"
ALGORITHM = "HS256"
SESSION_SECONDS = 7 * 24 * 3600
INTERNAL_SUBJECT = "aegis-internal"
MIN_PASSWORD_LENGTH = 8
MIN_SECRET_LENGTH = 32

PUBLIC_PATHS = frozenset(
    {
        "/",
        "/api/health",
        "/api/auth/login",
        "/api/auth/signup",
        "/api/auth/logout",
        "/api/auth/status",
    }
)

# Failed logins allowed per client + email before a temporary lockout.
MAX_FAILED_LOGINS = 10
LOCKOUT_SECONDS = 300

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------
def data_dir() -> Path:
    """Folder for runtime state (accounts, signing key). Never committed."""
    configured = os.getenv("AEGIS_DATA_DIR")
    path = Path(configured) if configured else Path(__file__).resolve().parents[1] / "data"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(data_dir() / "aegis.db", timeout=10, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    connection.execute("CREATE TABLE IF NOT EXISTS revoked_tokens (id TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
    return connection


_secret_lock = threading.Lock()


def _secret() -> str:
    """Signing key: JWT_SECRET if set, otherwise generated once and stored."""
    configured = os.getenv("JWT_SECRET", "").strip()
    if configured:
        if len(configured) < MIN_SECRET_LENGTH or configured.lower().startswith(("change", "your")):
            raise RuntimeError(
                f"JWT_SECRET must be a random string of at least {MIN_SECRET_LENGTH} characters. "
                "Leave it empty to have one generated for you."
            )
        return configured

    path = data_dir() / "jwt_secret"
    with _secret_lock:
        if not path.exists():
            # Write then link into place, so another process never reads a partial key.
            temporary = path.with_name(f"jwt_secret.{uuid.uuid4().hex}")
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="ascii") as handle:
                handle.write(secrets.token_hex(32))
            try:
                os.link(temporary, path)
            except FileExistsError:
                pass
            except OSError:
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
        return path.read_text(encoding="ascii").strip()


def check_configuration() -> None:
    """Fail at startup, not at first login, if auth cannot work."""
    _secret()
    with closing(_connect()):
        pass


# ---------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------
def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{base64.b64encode(salt).decode()}${base64.b64encode(_scrypt(password, salt)).decode()}"


def verify_password(password: str, stored: str) -> bool:
    salt, expected = (base64.b64decode(part) for part in stored.split("$"))
    return hmac.compare_digest(_scrypt(password, salt), expected)


# Checked when the email is unknown, so both cases take the same time.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


# ---------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------
class SignupClosed(Exception):
    pass


class EmailTaken(Exception):
    pass


def _public(row: sqlite3.Row) -> Dict[str, Any]:
    return {"id": row["id"], "name": row["name"], "email": row["email"]}


def signup_open(connection: Optional[sqlite3.Connection] = None) -> bool:
    """The first account can always be created; later ones only if enabled."""
    if os.getenv("AEGIS_ALLOW_SIGNUP", "").strip().lower() in {"1", "true", "yes"}:
        return True
    if connection is None:
        with closing(_connect()) as own:
            return signup_open(own)
    return connection.execute("SELECT 1 FROM users LIMIT 1").fetchone() is None


def create_user(name: str, email: str, password: str) -> Dict[str, Any]:
    user = {"id": str(uuid.uuid4()), "name": name.strip(), "email": email.strip().lower()}
    password_hash = hash_password(password)
    with closing(_connect()) as connection:
        # Take the write lock before checking, so two people cannot both be "first".
        connection.execute("BEGIN IMMEDIATE")
        try:
            if not signup_open(connection):
                raise SignupClosed
            connection.execute(
                "INSERT INTO users (id, name, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                (user["id"], user["name"], user["email"], password_hash, datetime.now(timezone.utc).isoformat()),
            )
            connection.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            connection.execute("ROLLBACK")
            raise EmailTaken from exc
        except BaseException:
            connection.execute("ROLLBACK")
            raise
    return user


def authenticate(email: str, password: str) -> Optional[Dict[str, Any]]:
    with closing(_connect()) as connection:
        row = connection.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
    if not verify_password(password, row["password_hash"] if row else _DUMMY_HASH):
        return None
    return _public(row) if row else None


def set_password(email: str, password: str) -> bool:
    with closing(_connect()) as connection:
        cursor = connection.execute(
            "UPDATE users SET password_hash = ? WHERE email = ?", (hash_password(password), email.strip().lower())
        )
        return cursor.rowcount == 1


# ---------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------
def _password_tag(password_hash: str) -> str:
    """Ties a session to the password it was opened with, so a new password ends it."""
    return hmac.new(_secret().encode(), password_hash.encode(), hashlib.sha256).hexdigest()[:32]


def create_token(subject: str, lifetime: int = SESSION_SECONDS) -> str:
    now = int(time.time())
    claims = {"sub": subject, "iat": now, "exp": now + lifetime, "jti": uuid.uuid4().hex}
    if subject != INTERNAL_SUBJECT:
        with closing(_connect()) as connection:
            row = connection.execute("SELECT password_hash FROM users WHERE id = ?", (subject,)).fetchone()
        claims["pwd"] = _password_tag(row["password_hash"]) if row else ""
    return jwt.encode(claims, _secret(), algorithm=ALGORITHM)


def _claims(token: str) -> Optional[Dict[str, Any]]:
    try:
        return jwt.decode(token, _secret(), algorithms=[ALGORITHM], options={"require": ["sub", "exp", "jti"]})
    except jwt.InvalidTokenError:
        return None


def revoke_token(token: str) -> None:
    """End one session before it expires."""
    claims = _claims(token)
    if claims is None:
        return
    with closing(_connect()) as connection:
        connection.execute("DELETE FROM revoked_tokens WHERE expires < ?", (int(time.time()),))
        connection.execute("INSERT OR IGNORE INTO revoked_tokens VALUES (?, ?)", (claims["jti"], claims["exp"]))


def user_from_token(token: str) -> Optional[Dict[str, Any]]:
    claims = _claims(token)
    if claims is None:
        return None
    if claims["sub"] == INTERNAL_SUBJECT:
        return {"id": INTERNAL_SUBJECT, "name": "Aegis", "email": ""}
    with closing(_connect()) as connection:
        if connection.execute("SELECT 1 FROM revoked_tokens WHERE id = ?", (claims["jti"],)).fetchone():
            return None
        row = connection.execute("SELECT * FROM users WHERE id = ?", (claims["sub"],)).fetchone()
    if row is None or not hmac.compare_digest(str(claims.get("pwd", "")), _password_tag(row["password_hash"])):
        return None
    return _public(row)


def internal_headers() -> Dict[str, str]:
    """Credentials for calls one Aegis module makes to another over HTTP."""
    return {"Authorization": f"Bearer {create_token(INTERNAL_SUBJECT, lifetime=60)}"}


# ---------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------
class AuthMiddleware:
    """Reject any request or WebSocket that has no valid session."""

    def __init__(self, app, allowed_origins: Iterable[str] = ()):
        self.app = app
        self.allowed_origins = frozenset(allowed_origins)

    def _origin_allowed(self, connection: HTTPConnection) -> bool:
        """Cookies are sent by the browser automatically, so check who is asking."""
        origin = connection.headers.get("origin")
        if not origin or origin in self.allowed_origins:
            return True
        return urlsplit(origin).hostname == connection.url.hostname

    def _authenticate(self, connection: HTTPConnection) -> Optional[Dict[str, Any]]:
        scheme, _, token = connection.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer" and token:
            return user_from_token(token.strip())
        cookie = connection.cookies.get(COOKIE_NAME)
        if cookie and self._origin_allowed(connection):
            return user_from_token(cookie)
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket") or (
            scope["type"] == "http" and scope["path"] in PUBLIC_PATHS
        ):
            await self.app(scope, receive, send)
            return

        user = self._authenticate(HTTPConnection(scope))
        if user is not None:
            scope.setdefault("state", {})["user"] = user
            await self.app(scope, receive, send)
        elif scope["type"] == "websocket":
            await receive()  # websocket.connect
            await send({"type": "websocket.close", "code": 1008})
        else:
            await _error(401, "Please log in")(scope, receive, send)


# ---------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------
router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str = ""
    password: str = ""


class SignupRequest(LoginRequest):
    name: str = ""


_failed_logins: Dict[str, List[float]] = {}
_failed_lock = threading.Lock()


def _recent_failures(key: str) -> List[float]:
    cutoff = time.monotonic() - LOCKOUT_SECONDS
    return [moment for moment in _failed_logins.get(key, []) if moment > cutoff]


def _record_failure(key: str) -> None:
    with _failed_lock:
        if len(_failed_logins) > 10_000:
            for stale in [k for k in _failed_logins if not _recent_failures(k)]:
                del _failed_logins[stale]
        _failed_logins[key] = _recent_failures(key) + [time.monotonic()]


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"message": message}, status_code=status)


def _start_session(request: Request, user: Dict[str, Any], status: int = 200) -> JSONResponse:
    response = JSONResponse({"user": user}, status_code=status)
    forwarded = request.headers.get("x-forwarded-proto", request.url.scheme)
    response.set_cookie(
        COOKIE_NAME,
        create_token(user["id"]),
        max_age=SESSION_SECONDS,
        httponly=True,
        samesite="strict",
        secure=forwarded == "https",
    )
    return response


@router.get("/status")
def status():
    return {"signup_open": signup_open()}


@router.post("/signup")
def signup(body: SignupRequest, request: Request):
    if not body.name.strip():
        return _error(400, "Name is required")
    if not _EMAIL_RE.match(body.email.strip()):
        return _error(400, "Enter a valid email address")
    if not MIN_PASSWORD_LENGTH <= len(body.password) <= 1024:
        return _error(400, f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    try:
        user = create_user(body.name, body.email, body.password)
    except SignupClosed:
        return _error(403, "Sign-up is closed. Set AEGIS_ALLOW_SIGNUP=true on the server to add accounts.")
    except EmailTaken:
        return _error(409, "An account with this email already exists")
    return _start_session(request, user, status=201)


@router.post("/login")
def login(body: LoginRequest, request: Request):
    key = f"{request.client.host if request.client else ''}|{body.email.strip().lower()}"
    if len(_recent_failures(key)) >= MAX_FAILED_LOGINS:
        return _error(429, "Too many failed attempts. Try again in a few minutes.")
    user = authenticate(body.email, body.password[:1024])
    if user is None:
        _record_failure(key)
        return _error(401, "Incorrect email or password")
    with _failed_lock:
        _failed_logins.pop(key, None)
    return _start_session(request, user)


@router.post("/logout")
def logout(request: Request):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        revoke_token(token)
    response = JSONResponse({"message": "Logged out"})
    response.delete_cookie(COOKIE_NAME, httponly=True, samesite="strict")
    return response


@router.get("/me")
def me(request: Request):
    return {"user": request.state.user}


# ---------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------
def _main(arguments: List[str]) -> int:
    import getpass

    if len(arguments) != 2 or arguments[0] != "reset-password":
        print("Usage: python -m backend.auth reset-password <email>")
        return 2
    password = getpass.getpass("New password: ")
    if not MIN_PASSWORD_LENGTH <= len(password) <= 1024:
        print(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
        return 1
    if not set_password(arguments[1], password):
        print("No account with that email")
        return 1
    print("Password updated")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
