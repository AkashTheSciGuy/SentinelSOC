
import hashlib
import hmac
import secrets
import time
from threading import Lock

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .settings import settings


router = APIRouter(
    prefix="/api/auth",
    tags=["Authentication"],
)

COOKIE_NAME = "sentinel_session"
ITERATIONS = 600_000

sessions = {}
sessions_lock = Lock()

LOGIN_WINDOW = 300
MAX_LOGIN_ATTEMPTS = 5

login_attempts: list[float] = []
login_attempts_lock = Lock()


def check_login_limit():
    now = time.monotonic()

    with login_attempts_lock:
        login_attempts[:] = [
            timestamp
            for timestamp in login_attempts
            if now - timestamp < LOGIN_WINDOW
        ]

        if len(login_attempts) >= MAX_LOGIN_ATTEMPTS:
            retry_after = max(
                1,
                int(LOGIN_WINDOW - (now - login_attempts[0])) + 1,
            )

            raise HTTPException(
                status_code=429,
                detail="Too many login attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        login_attempts.append(now)


def hash_password(password: str) -> str:
    salt = secrets.token_hex(32)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        ITERATIONS,
    ).hex()

    return f"pbkdf2_sha256${ITERATIONS}${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt, expected = stored.split("$")

        if algorithm != "pbkdf2_sha256":
            return False

        if int(rounds) != ITERATIONS:
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt),
            int(rounds),
        ).hex()

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError):
        return False


def token_digest(token: str) -> str:
    return hmac.new(
        settings.session_secret.encode("utf-8"),
        token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def create_session(username: str) -> str:
    token = secrets.token_urlsafe(48)
    now = time.time()

    with sessions_lock:
        expired = [
            key
            for key, session in sessions.items()
            if session["expires"] <= now
        ]

        for key in expired:
            sessions.pop(key, None)

        sessions[token_digest(token)] = {
            "username": username,
            "expires": now + settings.session_hours * 3600,
        }

    return token


def get_current_user(request: Request) -> str | None:
    token = request.cookies.get(COOKIE_NAME)

    if not token or not settings.session_secret:
        return None

    key = token_digest(token)

    with sessions_lock:
        session = sessions.get(key)

        if session is None:
            return None

        if session["expires"] <= time.time():
            sessions.pop(key, None)
            return None

        return session["username"]


def require_user(request: Request) -> str:
    username = get_current_user(request)

    if username is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
        )

    return username


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)



@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response):
    if (
        not settings.analyst_password_hash
        or len(settings.session_secret) < 32
    ):
        raise HTTPException(
            status_code=503,
            detail="Authentication has not been configured",
        )

    check_login_limit()

    password_valid = verify_password(
        body.password,
        settings.analyst_password_hash,
    )

    username_valid = hmac.compare_digest(
        body.username.encode("utf-8"),
        settings.analyst_username.encode("utf-8"),
    )

    if not username_valid or not password_valid:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password",
        )

    old_token = request.cookies.get(COOKIE_NAME)

    if old_token:
        with sessions_lock:
            sessions.pop(token_digest(old_token), None)

    token = create_session(settings.analyst_username)

    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        max_age=settings.session_hours * 3600,
        path="/",
    )

    response.headers["Cache-Control"] = "no-store"

    return {
        "authenticated": True,
        "username": settings.analyst_username,
    }

@router.get("/me")
def current_user(request: Request, response: Response):
    username = require_user(request)
    response.headers["Cache-Control"] = "no-store"

    return {
        "authenticated": True,
        "username": username,
    }


@router.post("/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(COOKIE_NAME)

    if token and settings.session_secret:
        with sessions_lock:
            sessions.pop(token_digest(token), None)

    response.delete_cookie(
        COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict",
    )

    return {"authenticated": False}
