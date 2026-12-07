"""FastAPI application for /api/*.

Hosts the JSON read API plus auto-generated OpenAPI/Swagger at /docs.
Mounted by ``seqsetup.app`` at the ``/api`` prefix, so the route paths
declared here are relative — e.g. ``@api.get("/runs")`` is reachable at
``/api/runs``.
"""

import json
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from ..context import AppContext
from ..models.api_token import ApiToken
from ..models.sequencing_run import RunStatus
from ..services.audit_log import audit
from ..services.run_exports import ExportDamaged, read_export
from .deps import api_actor, make_bearer_auth
from .schemas import ErrorResponse, RunListResponse, RunSummary
from ..utils.clock import as_utc


# Paging defaults / bounds for /api/runs. Caps protect the API against
# a token-holder pulling every run's metadata in one request.
_DEFAULT_PAGE_SIZE = 50
_MAX_PAGE_SIZE = 200
# The largest offset the list takes: MongoDB stores a $skip as a 64-bit
# integer, and a larger one reached the database (review 2026-10-28, api).
_MAX_OFFSET = 2**63 - 1

# FastAPI 0.142 traces requests and sets up OpenTelemetry export by itself when
# OTEL_EXPORTER_OTLP_* settings are present. SeqSetup sends no telemetry: both
# apps pass this, so nothing about a request leaves the server that way.
NO_TELEMETRY = {"tracing": False, "metrics": False, "logs": False,
                "operation_spans": False, "auto_configure": False}


# Pinned Swagger UI version. Audit C5 called out the "unpkg.com CDN with
# inline script and no CSP" combo; FastAPI's default /docs has the same
# shape. This page pins an exact version, pins each file's SHA-384, and
# restricts everything with a strict CSP.
#
# The assets are NOT same-origin: both the stylesheet and the script come
# from cdn.jsdelivr.net below, so this page needs internet access from the
# machine showing it and a lab with no outside network gets a blank one. An
# earlier version of this comment claimed same-origin hosting "via Swagger's
# UNPKG-served bundle", which was never true (review of ba3ee47, P2-2).
# Operators who want it offline can mirror these files behind
# /static/swagger and switch _SWAGGER_BASE.
_SWAGGER_VERSION = "5.33.1"
_SWAGGER_BASE = f"https://cdn.jsdelivr.net/npm/swagger-ui-dist@{_SWAGGER_VERSION}"

# SRI hashes pinned for Swagger UI 5.33.1: the SHA-384 of each file in the npm
# package swagger-ui-dist@5.33.1, whose registry integrity was checked; jsDelivr
# serves the same bytes. If a future version-bump replaces _SWAGGER_VERSION,
# regenerate these (e.g.
# ``curl -sL $URL | openssl dgst -sha384 -binary | openssl base64 -A``)
# or the browser will refuse to execute the script.
_SWAGGER_CSS_SRI = "sha384-Ov4/wv3j2bmct8cDc5X4ngJZohVPzEmc6uDPH8WeljUxO5vtoykvMEfbu9Vh6RaW"
_SWAGGER_JS_SRI = "sha384-ZPehFMQommnnuaZ4rpxgkgTT2DKFVp4hZC/7pLit+9Lek9T1YGSo23eHFbvNkXkw"

# The "/" after _SWAGGER_BASE matters: a CSP source path without a trailing
# "/" matches only that exact URL, never the files under it.
_SWAGGER_CSP = (
    "default-src 'none'; "
    f"script-src 'self' {_SWAGGER_BASE}/; "
    f"style-src 'self' {_SWAGGER_BASE}/ 'unsafe-inline'; "
    "img-src 'self' data: https:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

_SWAGGER_HTML = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SeqSetup API Documentation</title>
    <link rel="stylesheet" type="text/css" href="{_SWAGGER_BASE}/swagger-ui.css"
          integrity="{_SWAGGER_CSS_SRI}" crossorigin="anonymous">
    <style>
        html {{ box-sizing: border-box; overflow: -moz-scrollbars-vertical; overflow-y: scroll; }}
        *, *:before, *:after {{ box-sizing: inherit; }}
        body {{ margin: 0; background: #fafafa; }}
        .swagger-ui .topbar {{ display: none; }}
        .swagger-ui .info .title {{ font-size: 2rem; }}
        .swagger-ui .info {{ margin: 30px 0; }}
    </style>
</head>
<body>
    <div id="swagger-ui"></div>
    <script src="{_SWAGGER_BASE}/swagger-ui-bundle.js"
            integrity="{_SWAGGER_JS_SRI}" crossorigin="anonymous"></script>
    <script src="/api/docs/init.js"></script>
</body>
</html>"""

_SWAGGER_INIT_JS = """window.onload = function() {
    var ui = SwaggerUIBundle({
        url: "/api/openapi.json",
        dom_id: "#swagger-ui",
        deepLinking: true,
        presets: [SwaggerUIBundle.presets.apis],
        layout: "BaseLayout",
        persistAuthorization: true,
        tryItOutEnabled: true,
    });
    window.ui = ui;
};
"""


def _run_summary(run) -> RunSummary:
    """Convert a run — or a ``RunListing`` row — into the API DTO.

    Deliberately omits samples, generated exports, and PDF bytes — those
    are only returned by the explicit per-run endpoints. A token-holder
    that just wants to enumerate runs shouldn't bulk-dump finalized
    clinical payloads in a single request. The list endpoint hands in
    listing rows, which never held them in the first place
    (docs/design/2026-10-17-listing-summaries-design.md).
    """
    count = getattr(run, "sample_count", None)
    if count is None:
        count = len(run.samples) if run.samples else 0
    return RunSummary(
        id=run.id,
        run_name=run.run_name,
        status=run.status.value,
        instrument_platform=run.instrument_platform.value,
        flowcell_type=run.flowcell_type,
        created_at=as_utc(run.created_at),
        updated_at=as_utc(run.updated_at),
        created_by=run.created_by,
        sample_count=count,
        target=run.sheet_targets or None,
    )


def _schema_with_bearer(api: FastAPI) -> dict:
    """The generated schema, with the Bearer scheme every route needs.

    ``make_bearer_auth`` is a plain dependency, not one of FastAPI's
    security classes, so FastAPI generates no ``securitySchemes`` at all: a
    client generated from this schema, and Swagger UI's Authorize button,
    had nothing to go on, while every route answers 401 without a token
    (outside review of f490536, F14). Setting the same keys again is
    harmless -- FastAPI caches the schema and hands back the same dict.
    """
    schema = api.openapi()
    schemes = schema.setdefault("components", {}).setdefault("securitySchemes", {})
    schemes["BearerToken"] = {
        "type": "http",
        "scheme": "bearer",
        "description": "An API token, made by an admin under Admin > API Tokens.",
    }
    schema["security"] = [{"BearerToken": []}]
    # This app is MOUNTED at /api, so its generated paths are "/runs",
    # "/runs/{run_id}/json" and so on. Without a servers entry a tool pointed
    # at this schema calls those paths at the host root, where they are 303s
    # to /login and 404s -- and the docs now tell people to point their own
    # tool at it (review of ba3ee47, P1-1).
    schema["servers"] = [{"url": "/api"}]
    return schema


def create_api_app(ctx: AppContext) -> FastAPI:
    """Build the FastAPI app for /api/*.

    The hand-maintained openapi.py is replaced by FastAPI's auto-generated
    spec at /openapi.json (which becomes /api/openapi.json after mounting).
    Swagger UI lives at /docs (mounted to /api/docs) — same-origin with CSP.

    The ``ctx`` is closed over by both the auth dependency and the route
    handlers — uniform binding. Tests get isolation via fresh_app's full
    module reload; production never swaps the context at runtime.
    """
    api = FastAPI(
        title="SeqSetup API",
        description=(
            "Read-only JSON API for sequencing-run metadata and pre-generated "
            "exports. Only runs in ``ready`` or ``archived`` status are exposed; "
            "drafts are never returned via the API."
        ),
        version="2.0",
        # Disable FastAPI's public openapi.json + /docs. We re-serve both
        # behind Bearer auth below — disclosing the API schema (endpoint
        # names, parameter shapes, status codes) anonymously is unnecessary
        # for a clinical-tenant deployment.
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
        telemetry=NO_TELEMETRY,
    )

    bearer_auth = make_bearer_auth(ctx)
    AuthToken = Annotated[ApiToken, Depends(bearer_auth)]

    @api.get("/openapi.json", include_in_schema=False)
    def openapi_schema(_token: AuthToken) -> Response:
        """OpenAPI schema, Bearer-token gated.

        FastAPI's default ``/openapi.json`` is anonymous. For a clinical
        deployment we treat schema disclosure as a low-value but
        unnecessary exposure and gate it behind the same Bearer auth that
        protects every other API surface.
        """
        return Response(
            content=json.dumps(_schema_with_bearer(api)),
            media_type="application/json",
        )

    @api.get("/docs", include_in_schema=False)
    def swagger_ui_html(_token: AuthToken) -> Response:
        """Serve a Swagger UI page with a strict CSP and pinned, SRI-checked
        assets, in place of FastAPI's built-in /docs (inline script, no CSP
        — audit finding C5). Bearer-token gated, so an unauthenticated
        visitor does not see the full endpoint surface rendered
        interactively.

        A browser cannot reach this page: a navigation sends the session
        cookie and never an Authorization header, so a signed-in user gets
        401 here and at /api/docs/init.js and /api/openapi.json, which the
        page itself fetches. The assets also come from cdn.jsdelivr.net.
        docs/api-reference/runs.rst says both plainly; the written reference
        there covers every endpoint (review of f490536, F14).
        """
        return Response(
            content=_SWAGGER_HTML,
            media_type="text/html",
            headers={"Content-Security-Policy": _SWAGGER_CSP},
        )

    @api.get("/docs/init.js", include_in_schema=False)
    def swagger_ui_init_js(_token: AuthToken) -> Response:
        """Same-origin Swagger UI init script (no inline JS in the page)."""
        return Response(content=_SWAGGER_INIT_JS, media_type="application/javascript")

    ALLOWED_API_STATUSES = {RunStatus.READY, RunStatus.ARCHIVED}

    def _check_run_access(run):
        """Raise the right HTTPException if the run isn't accessible via API."""
        if not run:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
        if run.status not in ALLOWED_API_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Run not available via API. Only ready or archived runs can be accessed.",
            )

    @api.get(
        "/runs",
        response_model=RunListResponse,
        summary="List ready or archived runs",
        responses={
            400: {"model": ErrorResponse, "description": "Invalid status filter"},
            401: {"model": ErrorResponse, "description": "Missing or invalid Bearer token"},
            429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
        },
    )
    def list_runs(
        request: Request,
        token: AuthToken,
        response: Response,
        status_filter: Annotated[
            str,
            Query(
                alias="status",
                description='Filter by run status. Allowed: "ready" or "archived".',
            ),
        ] = "ready",
        limit: Annotated[
            int,
            Query(ge=1, le=_MAX_PAGE_SIZE, description="Maximum number of results per page."),
        ] = _DEFAULT_PAGE_SIZE,
        offset: Annotated[
            int,
            Query(ge=0, le=_MAX_OFFSET, description="Zero-based offset into the result set."),
        ] = 0,
    ) -> RunListResponse:
        """Return a paginated, minimal-DTO list of runs.

        The bulky finalized payloads (samples, Sample Sheets, JSON, PDF)
        live behind their explicit per-run endpoints — not in this list.

        Note: the parameter is named ``status_filter`` internally to avoid
        shadowing the imported ``fastapi.status`` enum, but the query
        parameter is exposed as ``?status=`` via Query(alias=...).

        ``total`` is counted in the database alongside the page rather than
        taken from one loaded list, so a run marked Ready or archived
        between the two queries can make it one out of step with the pages.
        Treat it as the size of the result set at the moment it was counted.
        """
        if status_filter not in ("ready", "archived"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid status. Only 'ready' and 'archived' are allowed via API.",
            )
        # Listing rows, not whole runs, with the order, the offset and the
        # limit done in the database — the limit used to be applied after
        # every run had been loaded (docs/design/
        # 2026-10-17-listing-summaries-design.md).
        total = ctx.run_repo.count_summaries(status_filter)
        page = ctx.run_repo.list_summaries(
            status_filter, newest_first=True, limit=limit, skip=offset)
        audit(
            "api.runs.listed",
            actor=api_actor(token),
            status=status_filter,
            limit=limit,
            offset=offset,
            returned=len(page),
        )
        # Like every file endpoint: the list of what is served is never kept
        # by a cache (review 2026-10-28, api).
        response.headers["Cache-Control"] = "no-store"
        return RunListResponse(
            items=[_run_summary(r) for r in page],
            total=total,
            limit=limit,
            offset=offset,
        )

    def served(run, kind: str, token):
        """The run's stored ``kind``, through the one reader
        (services/run_exports.py). A file that cannot be served as it was
        stored answers 500 with the message naming it
        (docs/design/2026-10-16-export-files-own-records-design.md)."""
        try:
            return read_export(ctx, run, kind, actor=api_actor(token))
        except ExportDamaged as damaged:
            raise HTTPException(status_code=500, detail=str(damaged))

    @api.get(
        "/runs/{run_id}/samplesheet-v2",
        response_class=Response,
        summary="Download SampleSheet v2 (CSV) for a ready run",
        responses={
            200: {"content": {"text/csv": {}}, "description": "SampleSheet v2 CSV"},
            401: {"model": ErrorResponse, "description": "Missing or invalid Bearer token"},
            403: {"model": ErrorResponse, "description": "Run not in ready or archived status"},
            404: {"model": ErrorResponse, "description": "Run not found"},
            429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
            500: {"model": ErrorResponse,
                  "description": "The stored file cannot be served as it was stored"},
        },
    )
    def get_samplesheet_v2(
        token: AuthToken,
        run_id: Annotated[str, Path(description="Run identifier (UUID).")],
    ):
        run = ctx.run_repo.get_by_id(run_id)
        _check_run_access(run)
        content = served(run, "samplesheet_v2", token)
        audit("api.run.read", actor=api_actor(token), target=run_id, resource="samplesheet_v2")
        return Response(
            content=content,
            media_type="text/csv",
            headers={"Cache-Control": "no-store"},
        )

    @api.get(
        "/runs/{run_id}/samplesheet-v1",
        response_class=Response,
        summary="Download SampleSheet v1 (CSV) for a ready run",
        responses={
            200: {"content": {"text/csv": {}}},
            401: {"model": ErrorResponse, "description": "Missing or invalid Bearer token"},
            403: {"model": ErrorResponse, "description": "Run not in ready or archived status"},
            404: {"model": ErrorResponse, "description": "Run not found or sheet not generated"},
            429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
            500: {"model": ErrorResponse,
                  "description": "The stored file cannot be served as it was stored"},
        },
    )
    def get_samplesheet_v1(
        token: AuthToken,
        run_id: Annotated[str, Path(description="Run identifier (UUID).")],
    ):
        run = ctx.run_repo.get_by_id(run_id)
        _check_run_access(run)
        # A v1 the run withheld is not served, as on the run's page, even if
        # its manifest names one (only a hand edit makes that; review
        # 2026-10-28, api).
        content = None if run.samplesheet_v1_withheld else served(run, "samplesheet_v1", token)
        if not content:
            # Why Mark Ready made none, when it stored why (spec 2026-10-05
            # group A3, §3).
            detail = (
                f"No v1 sheet for this run: {run.samplesheet_v1_withheld}."
                if run.samplesheet_v1_withheld
                else "SampleSheet v1 not available for this run"
            )
            raise HTTPException(status_code=404, detail=detail)
        audit("api.run.read", actor=api_actor(token), target=run_id, resource="samplesheet_v1")
        return Response(
            content=content,
            media_type="text/csv",
            headers={"Cache-Control": "no-store"},
        )

    @api.get(
        "/runs/{run_id}/json",
        summary="Download full JSON metadata for a ready run",
        responses={
            401: {"model": ErrorResponse, "description": "Missing or invalid Bearer token"},
            403: {"model": ErrorResponse, "description": "Run not in ready or archived status"},
            404: {"model": ErrorResponse, "description": "Run not found"},
            429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
            500: {"model": ErrorResponse,
                  "description": "The stored file cannot be served as it was stored"},
        },
    )
    def get_json(
        token: AuthToken,
        run_id: Annotated[str, Path(description="Run identifier (UUID).")],
    ):
        run = ctx.run_repo.get_by_id(run_id)
        _check_run_access(run)
        content = served(run, "json", token)
        audit("api.run.read", actor=api_actor(token), target=run_id, resource="json")
        return Response(
            content=content,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    @api.get(
        "/runs/{run_id}/validation-report",
        summary="Download validation report (JSON) for a ready run",
        responses={
            401: {"model": ErrorResponse, "description": "Missing or invalid Bearer token"},
            403: {"model": ErrorResponse, "description": "Run not in ready or archived status"},
            404: {"model": ErrorResponse, "description": "Run not found"},
            429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
            500: {"model": ErrorResponse,
                  "description": "The stored file cannot be served as it was stored"},
        },
    )
    def get_validation_json(
        token: AuthToken,
        run_id: Annotated[str, Path(description="Run identifier (UUID).")],
    ):
        run = ctx.run_repo.get_by_id(run_id)
        _check_run_access(run)
        content = served(run, "validation_json", token)
        audit("api.run.read", actor=api_actor(token), target=run_id, resource="validation_json")
        return Response(
            content=content,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    @api.get(
        "/runs/{run_id}/validation-pdf",
        response_class=Response,
        summary="Download validation report (PDF) for a ready run",
        responses={
            200: {"content": {"application/pdf": {}}},
            401: {"model": ErrorResponse, "description": "Missing or invalid Bearer token"},
            403: {"model": ErrorResponse, "description": "Run not in ready or archived status"},
            404: {"model": ErrorResponse, "description": "Run not found"},
            429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
            500: {"model": ErrorResponse,
                  "description": "The stored file cannot be served as it was stored"},
        },
    )
    def get_validation_pdf(
        token: AuthToken,
        run_id: Annotated[str, Path(description="Run identifier (UUID).")],
    ):
        run = ctx.run_repo.get_by_id(run_id)
        _check_run_access(run)
        content = served(run, "validation_pdf", token)
        audit("api.run.read", actor=api_actor(token), target=run_id, resource="validation_pdf")
        return Response(
            content=content,
            media_type="application/pdf",
            headers={"Cache-Control": "no-store"},
        )

    return api
