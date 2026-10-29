"""Main application module.

Single FastAPI host. HTML routes are registered as Starlette
``Route(...)`` objects appended to ``app.routes``; the ``/api/*``
surface is a FastAPI sub-app mounted at /api. FastAPI is used purely as
a Starlette-with-decorator-sugar host for the HTML side — the JSON API
uses its full Pydantic/OpenAPI toolkit.

All HTML rendering is via Jinja2 + jinja2-fragments through the
``render()`` helper in ``seqsetup.templating``. Templates live under
``src/seqsetup/templates/``.

Middleware order (outermost → innermost):
    SecurityHeadersMiddleware  ← response-header decorator
    OriginCheckMiddleware       ← CSRF defense-in-depth
    SessionMiddleware           ← parses/sets the session cookie
    AuthMiddleware              ← requires ``request.session`` to exist
    BodyLimitMiddleware         ← caps each request body (413)
"""

import os
from pathlib import Path

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import RedirectResponse
from starlette.staticfiles import StaticFiles

from .api.app import NO_TELEMETRY, create_api_app
from .body_limit import BodyLimitMiddleware
from .csrf import OriginCheckMiddleware
from .data.instruments import log_instruments_file, set_instrument_definition_repo
from .exception_handlers import install as install_exception_handlers
from .middleware import AuthMiddleware
from .routes import api_tokens, auth, dashboard, edit_lock, export, indexes, local_users, main, profiles, run_templates, runs, samples, served_runs, validation, wizard
from .routes.admin import (
    audit as admin_audit,
    authentication as admin_authentication,
    config_sync as admin_config_sync,
    deleted_runs as admin_deleted_runs,
    instruments as admin_instruments,
    logs as admin_logs,
    sample_api as admin_sample_api,
)
from .security_headers import SecurityHeadersMiddleware, https_only_from_env, server_error_handler
from .services.log_capture import setup_log_capture
from .services.sample_api import check_lims_allowed_nets, check_lims_api_key, check_lims_host
from .services import web_sessions
from .services.audit_log import set_actor_fingerprint_secret, set_audit_sink
from .context import AppContext
from .services.database import init_db
from .services.scheduler import ProfileSyncScheduler
from .startup import resolve_session_secret
from .utils.clock import check_display_zone

# Static files directory
_STATIC_DIR = Path(__file__).parent / "static"

# A TZ that names no known time zone stops the start: times would otherwise
# be shown in UTC without anyone noticing (utils/clock.py).
check_display_zone()

# Production deployments must set SEQSETUP_HTTPS_ONLY=1 so the session cookie
# carries the Secure attribute. Local-dev HTTP leaves it unset. A value it does
# not know stops the start here, before anything connects (security_headers.py).
_SESS_HTTPS_ONLY = https_only_from_env()

# A SEQSETUP_LIMS_ALLOWED_NETS that is not CIDR, or that reaches into a network
# no LIMS may be called on, stops the start; so does the removed
# SEQSETUP_LIMS_ALLOW_PRIVATE_NETS (services/sample_api.py). So does an api-key
# with no SEQSETUP_LIMS_HOST beside it: the key goes to that server only.
check_lims_allowed_nets()
check_lims_api_key()
check_lims_host()

# Resolve session secret
_SESSION_SECRET = resolve_session_secret()

# A refused sign-in whose typed name SeqSetup cannot place is recorded as a
# marker plus a keyed fingerprint of what was typed; the key comes from the
# session secret, so it is stable for this deployment and useless elsewhere
# (services/audit_log.py).
set_actor_fingerprint_secret(_SESSION_SECRET)

# Build one context for routes, middleware, the API and the scheduler.
_ctx = AppContext(init_db())


# Disable FastAPI's built-in /docs, /redoc and /openapi.json at the root —
# the JSON API has its own same-origin Swagger UI at /api/docs (with a
# strict CSP) served by the mounted sub-app. A root-level Swagger would
# duplicate the surface and bypass the CSP.
app = FastAPI(
    title="SeqSetup",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    telemetry=NO_TELEMETRY,
)

app.state.ctx = _ctx

# Middleware ordering: Starlette's add_middleware prepends — the LAST
# add_middleware call ends up OUTERMOST. So the order below produces the
# wrap order documented in the module docstring (Security → Origin →
# Session → Auth → BodyLimit → app).
#
# Each request body is capped at 2 MB; only the two routes that take a sample
# file, or its text back, take more (body_limit.py). The cap is innermost: a
# BaseHTTPMiddleware (Origin, Auth) reads the body inside a task group, which
# would wrap the cap's 413 in an ExceptionGroup that no handler catches (a 500).
app.add_middleware(BodyLimitMiddleware, by_path=[
    (r"/runs/[^/]+/samples/preview", samples.PREVIEW_MAX_BODY_BYTES),
    (r"/runs/[^/]+/samples/bulk", samples.ADD_MAX_BODY_BYTES),
])
app.add_middleware(AuthMiddleware)
# Logins live server-side (services/web_sessions.py): 30 minutes unused or
# 8 hours after login ends them, whatever the cookie says. The cookie's own
# max_age is set to the same hard cap so browsers drop it too.
# SEQSETUP_SESSION_IDLE_SECONDS / SEQSETUP_SESSION_MAX_AGE_SECONDS override.
_SESSION_POLICY = web_sessions.SessionPolicy.from_env()
web_sessions.set_policy(_SESSION_POLICY)

# Project-specific cookie name. Starlette's default ``session`` would
# collide with other Starlette apps that happen to share a host (an
# operator running seqsetup behind a reverse proxy alongside an unrelated
# Starlette dashboard would see cookies overwrite each other). Pinning a
# distinct name eliminates that surprise.
app.add_middleware(
    SessionMiddleware,
    secret_key=_SESSION_SECRET,
    same_site="strict",
    https_only=_SESS_HTTPS_ONLY,
    max_age=_SESSION_POLICY.max_age_seconds,
    session_cookie="seqsetup_session",
)
app.add_middleware(OriginCheckMiddleware)
app.add_middleware(SecurityHeadersMiddleware, https_only=_SESS_HTTPS_ONLY)

# Register HTML-aware exception handlers (HTTPException, RequestValidationError,
# ConflictError). Must be registered AFTER middleware and BEFORE the /api sub-app
# mount so that the sub-app can keep its own JSON-default handlers.
install_exception_handlers(app)
# An unhandled error's 500 is made outside every middleware above; this handler
# gives it the security headers (security_headers.py).
app.add_exception_handler(Exception, server_error_handler(_SESS_HTTPS_ONLY))

# Static asset mounts. The previous FastHTML host auto-mounted these by
# scanning the static dir; FastAPI/Starlette needs each subdir mounted
# explicitly. Template references (/css/app.css, /js/app.js,
# /img/favicon.svg) are unchanged.
app.mount("/css", StaticFiles(directory=str(_STATIC_DIR / "css")), name="css")
app.mount("/js", StaticFiles(directory=str(_STATIC_DIR / "js")), name="js")
app.mount("/img", StaticFiles(directory=str(_STATIC_DIR / "img")), name="img")
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


# Browsers default to /favicon.ico but the real icon is /img/favicon.svg.
# Redirect rather than 404 — silences noisy access logs on every page load.
@app.get("/favicon.ico", include_in_schema=False)
def _favicon_redirect():
    return RedirectResponse("/img/favicon.svg", status_code=301)

# Initialize services
set_instrument_definition_repo(_ctx.instrument_definition_repo)  # Enable synced instruments
set_audit_sink(_ctx.audit_event_repo)  # Keep every audit event; before the scheduler starts
_scheduler = ProfileSyncScheduler(_ctx.github_sync_service, _ctx.profile_sync_config_repo)
_scheduler.start()
setup_log_capture(["seqsetup"])
log_instruments_file()  # after log capture, so Admin → Logs shows it too

# Mount the FastAPI sub-app for /api/* — auto-generated OpenAPI at
# /api/openapi.json and same-origin Swagger UI at /api/docs.
# Mount BEFORE the HTML route registrations so /api/* path matching wins.
_api_subapp = create_api_app(_ctx)
app.mount("/api", _api_subapp)

# HTML route registration. Order matters because Starlette matches in
# registration order and several paths share prefixes:
#   - Specific paths before generic patterns
#   - /runs/new/* before /runs/{run_id}
#   - /runs/{run_id}/validation, /runs/{run_id}/samples/... before /runs/{run_id}
#   - /runs/{run_id} (edit page) registered LAST
app.include_router(auth.make_router(_ctx))
app.include_router(admin_authentication.router)
app.include_router(admin_config_sync.router)
app.include_router(admin_instruments.router)
app.include_router(admin_logs.router)
app.include_router(admin_audit.router)
app.include_router(admin_deleted_runs.router)
app.include_router(admin_sample_api.router)
app.include_router(api_tokens.router)
app.include_router(local_users.router)
app.include_router(dashboard.router)
app.include_router(indexes.router)
app.include_router(profiles.router)
app.include_router(wizard.router)
app.include_router(samples.router)
app.include_router(run_templates.router)
app.include_router(runs.router)
app.include_router(edit_lock.router)
app.include_router(export.router)
app.include_router(served_runs.router)
app.include_router(validation.router)
app.include_router(main.router)


def main_func():
    """Entry point for running the application."""
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5001)


if __name__ == "__main__":
    main_func()
