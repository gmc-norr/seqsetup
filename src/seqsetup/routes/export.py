"""Download the immutable files written when a run was marked Ready."""

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from ..context import AppContext
from ..models.sequencing_run import SequencingRun
from ..services.audit_log import audit
from ..services.run_exports import read_export
from ..services.samplesheet_v1_exporter import SampleSheetV1Exporter
from .dependencies import get_ctx, get_exportable_run
from .utils import attachment_disposition, get_username, sanitize_filename


router = APIRouter(tags=["export"])

# kind -> (default filename, suffix, media type)
_FILES = {
    "samplesheet_v2": ("SampleSheet", "_v2_BCLConvert.csv", "text/csv"),
    "samplesheet_v1": ("SampleSheet", "_v1_bcl2fastq.csv", "text/csv"),
    "json": ("run_metadata", ".json", "application/json"),
    "validation_json": ("validation_report", "_validation.json", "application/json"),
    "validation_pdf": ("validation_report", "_validation.pdf", "application/pdf"),
}


def _attachment_headers(name: str, default: str, suffix: str) -> dict:
    return {
        "Content-Disposition": attachment_disposition(
            sanitize_filename(name, default), default, suffix),
        "Cache-Control": "no-store",
    }


def _download(request: Request, run: SequencingRun, ctx: AppContext, kind: str) -> Response:
    default, suffix, media_type = _FILES[kind]
    headers = _attachment_headers(run.run_name, default, suffix)
    actor = get_username(request)
    content = read_export(ctx, run, kind, actor=actor)
    audit("export.downloaded", actor=actor, target=run.id, format=kind)
    return Response(content=content, media_type=media_type, headers=headers)


@router.get("/runs/{run_id}/export/samplesheet-v2")
def export_samplesheet_v2(
    request: Request,
    run: SequencingRun = Depends(get_exportable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    return _download(request, run, ctx, "samplesheet_v2")


@router.get("/runs/{run_id}/export/samplesheet-v1")
def export_samplesheet_v1(
    request: Request,
    run: SequencingRun = Depends(get_exportable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    if not SampleSheetV1Exporter.supports(run.instrument_platform):
        return Response("SampleSheet v1 not supported for this instrument", status_code=400)
    if run.samplesheet_v1_withheld:
        return Response(f"No v1 sheet for this run: {run.samplesheet_v1_withheld}.", status_code=409)
    return _download(request, run, ctx, "samplesheet_v1")


@router.get("/runs/{run_id}/export/json")
def export_json(
    request: Request,
    run: SequencingRun = Depends(get_exportable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    return _download(request, run, ctx, "json")


@router.get("/runs/{run_id}/export/validation-report")
def export_validation_json(
    request: Request,
    run: SequencingRun = Depends(get_exportable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    return _download(request, run, ctx, "validation_json")


@router.get("/runs/{run_id}/export/validation-pdf")
def export_validation_pdf(
    request: Request,
    run: SequencingRun = Depends(get_exportable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    return _download(request, run, ctx, "validation_pdf")
