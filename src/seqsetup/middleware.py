"""Authentication middleware.

A pure Starlette ``BaseHTTPMiddleware`` so it applies to every route on
the app. The previous Beforeware-based implementation only wrapped
FastHTML's ``@rt``-decorated handlers; routes registered directly on
``app.routes`` would have bypassed auth entirely.
"""

import logging
import re

from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse

from .context import AppContext
from .services import web_sessions

logger = logging.getLogger(__name__)

# Routes that don't require authentication. /api/* is owned by the
# FastAPI sub-app and short-circuited in dispatch() below regardless of
# this set.
PUBLIC_ROUTES = {"/login", "/login/submit", "/favicon.ico"}

# Static-asset URL prefixes that bypass auth. Trailing-slash form is
# load-bearing — a bare "/css" prefix would also exempt a hypothetical
# future route like "/cssadmin", which CLAUDE.md treats as a hard rule
# violation ("never add unprotected routes").
_STATIC_PREFIXES = ("/static/", "/css/", "/js/", "/img/")

# Shown in the page's error banner when a background (HTMX) action meets an
# ended login. The page is kept, so what the user typed is not lost.
ENDED_LOGIN_MESSAGE_HTML = (
    '<div class="error-message">Your login has ended, so this was not saved. '
    'What you typed is still on this page. '
    '<a href="/login" target="_blank" rel="noopener" class="underline">Log in again</a> '
    'in a new tab, then try again here.</div>'
)
# The same for a background read (nothing was being saved).
ENDED_LOGIN_READ_MESSAGE_HTML = (
    '<div class="error-message">Your login has ended. '
    '<a href="/login" target="_blank" rel="noopener" class="underline">Log in again</a> '
    'in a new tab, then try again here.</div>'
)


def _is_htmx(request: Request) -> bool:
    return request.headers.get("HX-Request", "").lower() == "true"


def _banner(body: str, status: int) -> HTMLResponse:
    """An error for the page's error banner (see static/js/app.js)."""
    # HX-Reselect "unset": an hx-select inherited by the element that sent
    # the request would otherwise pick a part the message lacks and show
    # nothing.
    return HTMLResponse(body, status_code=status, headers={
        "HX-Retarget": "#error-banner", "HX-Reswap": "innerHTML",
        "HX-Reselect": "unset", "Cache-Control": "no-store"})


def _resolve(ctx: AppContext, ticket: str, in_use: bool = True):
    return web_sessions.resolve(
        ctx.web_session_repo, ctx.local_user_repo, ticket,
        web_sessions.utcnow(), web_sessions.current_policy(), in_use=in_use,
        directory_on=lambda: web_sessions.directory_sign_in_on(ctx.auth_config_repo))


# The edit page's "still here" (routes/edit_lock.py) is sent by the page, not
# by its user: it must not hold off the idle logout (review P1, 2026-10-13).
_NOT_USE = re.compile(r"^/runs/[^/]+/edit-lock/heartbeat$")


class AuthMiddleware(BaseHTTPMiddleware):
    """Session-based authentication for HTML routes.

    Sets ``request.scope["auth"]`` to the authenticated User on protected
    paths; redirects to /login when no session is present. Skips public
    paths, static assets, and the entire /api/* surface (owned by the
    FastAPI sub-app's own Bearer-auth dependency).
    """

    async def dispatch(self, request: Request, call_next):
        # The path the router matches. Never request.url.path: Starlette
        # rebuilds that from the Host header, so a Host like "x/api" made
        # every page look like /api/... and skipped the login.
        path = request.scope["path"]

        # Browsers never send "." or ".." segments, and a hop that collapsed
        # them after this check would turn an exempt prefix (/api/, /static/)
        # into a protected page.
        if any(segment in (".", "..") for segment in path.split("/")):
            return PlainTextResponse("Bad Request", status_code=400)

        # Public paths and static assets: pass through with no auth.
        if path in PUBLIC_ROUTES or path.startswith(_STATIC_PREFIXES):
            request.scope["auth"] = None
            return await call_next(request)

        # API surface is handled by the mounted FastAPI sub-app. Skipping
        # here avoids running both the session check and the Bearer-auth
        # check on every API request.
        if path.startswith("/api/") or path == "/api":
            request.scope["auth"] = None
            return await call_next(request)

        # Session-backed HTML routes. The cookie holds only a ticket; the
        # login itself lives server-side (services/web_sessions.py).
        try:
            sess = request.session
        except AssertionError:
            # No SessionMiddleware installed (e.g., tests that mount this
            # middleware in isolation). Treat as anonymous.
            sess = {}

        ticket = sess.get("sid")
        try:
            user = await run_in_threadpool(
                _resolve, request.app.state.ctx, ticket, not _NOT_USE.match(path)) if ticket else None
        except Exception:
            # Never let a request through on a guess.
            logger.exception("Login check failed: database unavailable")
            if _is_htmx(request):
                return _banner('<div class="error-message">Database unavailable.</div>', 503)
            return PlainTextResponse("Database unavailable", status_code=503)

        if user is None:
            sess.clear()
            if _is_htmx(request):
                is_read = request.method in ("GET", "HEAD")
                return _banner(ENDED_LOGIN_READ_MESSAGE_HTML if is_read
                               else ENDED_LOGIN_MESSAGE_HTML, 401)
            return RedirectResponse("/login", status_code=303)

        request.scope["auth"] = user
        return await call_next(request)
