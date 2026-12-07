"""Run configuration routes.

Uses APIRouter + Depends(get_editable_run) for the simple
mutation handlers (DRAFT-only). update_status uses
Depends(get_archivable_run) because status transitions cross the
editable boundary (DRAFT->READY, READY->DRAFT, READY->ARCHIVED).
ARCHIVED is terminal — no transition out.

All persistence goes through `with saving_run(run, ctx, request):`
which calls run.touch(updated_by=...) before ctx.run_repo.save(run)
and skips touch+save if the body raises.
"""

import hashlib
import json
import logging
import re
from contextlib import contextmanager
from typing import Annotated, Optional

from bson import BSON
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from starlette.datastructures import FormData
from starlette.responses import HTMLResponse, Response

from ..context import AppContext
from ..data.instruments import (
    get_default_cycles,
    get_flowcells_for_instrument,
    get_index_cycle_options,
    get_lanes_for_flowcell,
    get_reagent_kit_max_cycles,
    get_reagent_kits_for_flowcell,
    i5_workflow_names,
    I5DirectionChanged,
    is_instrument_enabled_by_name,
    no_settings_reason,
    reading_synced_records,
    run_i5_direction,
    SyncedInstrumentsUnusable,
)
from ..models.instrument_definition import InstrumentRecordError
from ..models.sequencing_run import (
    InstrumentPlatform, RunCycles, RunStatus, SequencingRun,
)
from ..repositories.base import ConflictError
from ..services.audit_log import audit
from ..services.cycle_calculator import CycleCalculator
from ..services.github_sync import unfinished_sync_message
from ..services.run_exports import (
    ExportFileMissing, ExportFileNotStored, ExportFileTooBig,
    export_file_too_big_message, write_exports,
)
from ..services.json_exporter import JSONExporter
from ..services.samplesheet_v2_exporter import SampleSheetV2Exporter
from ..services.samplesheet_v1_exporter import SampleSheetV1Exporter
from ..services.sheet_plan import SheetPlanChanged, SheetPlanProblem
from ..services.sheet_target import sheet_targets
from ..services.validation import (
    ValidationService, clear_validation_cache, validation_inputs_version,
)
from ..services.validation_report import ValidationReportJSON, ValidationReportPDF
from ..services.validation_summary import error_messages
from ..services.versioned_tests import offered_tests
from ..templating import render, templates
from ..services import edit_locks
from ..services.edit_locks import EditLockRefused
from .dependencies import (get_archivable_run, get_ctx, get_editable_run, require_edit_lock,
                           saving_run, submitted_form, wait_for_run_turn)
from .utils import (archive_version_refusal, check_status_transition, get_username, sanitize_string,
                    selected_kit_id, setup_panel_context)


logger = logging.getLogger(__name__)


# Fields that are run *outputs* or per-touch metadata, not inputs to export
# generation. Excluded from the fingerprint below so a concurrent edit that
# only bumps ``updated_at`` (e.g. a different code path calling ``touch()``
# without changing any export-relevant field) doesn't cause a false refusal.
_FINGERPRINT_IGNORED_KEYS = (
    "updated_at",
    "updated_by",
    "_loaded_updated_at",
    "exports",
    "samplesheet_v1_withheld",
    "sheet_targets",
)


class ChecksFailedDuringExport(Exception):
    """The check the validation report is made from found an error that
    Mark Ready's own check did not: a sync changed an input in between
    (review P3-2, 2026-10-13). Nothing is stored."""

    def __init__(self):
        super().__init__(
            "The checks found an error while the exports were being generated, so the run "
            "was not marked Ready. The run is still a Draft. Read the Check panel, then "
            "mark it Ready again."
        )


def _pregenerate_exports(
    run: SequencingRun, ctx: AppContext, plan_fingerprint: Optional[str] = None,
) -> tuple:
    """Generate all run exports against the current state snapshot.

    Returns ``(samplesheet_v2, samplesheet_v1, json_export, validation_json,
    validation_pdf, i5_direction)``. The v1 entry is ``None`` for platforms
    that don't support the legacy IEM format. ``i5_direction`` is the one
    every export was written with, for the sheets' targets
    (services/sheet_target.py): the writers each read it again, so it is
    read before and after them, and ``I5DirectionChanged`` is raised if a
    sync moved it in between (review, 2026-10-13).
    Raises on any export failure so the
    caller can refuse the status transition without persisting half-mutated
    state — the responsibility for converting that to a 500 lives at the
    handler boundary, not here.

    ``plan_fingerprint`` is the fingerprint of the sheet plan Mark Ready's
    checks passed: the v2 writer and the validation report made here must
    come from a plan with the same one, or ``SheetPlanChanged`` is raised
    (spec 2026-10-05 group A3, §1).
    """
    i5_direction = run_i5_direction(run)
    ss_v2 = SampleSheetV2Exporter.export(
        run,
        test_profile_repo=ctx.test_profile_repo,
        app_profile_repo=ctx.app_profile_repo,
        instrument_config=ctx.instrument_config,
        plan_fingerprint=plan_fingerprint,
    )
    ss_v1 = None
    if SampleSheetV1Exporter.supports(run.instrument_platform):
        ss_v1 = SampleSheetV1Exporter.export(run)

    result = ValidationService.validate_run(
        run,
        test_profile_repo=ctx.test_profile_repo,
        app_profile_repo=ctx.app_profile_repo,
        instrument_config=ctx.instrument_config,
    )
    if plan_fingerprint is not None and result.sheet_plan_fingerprint != plan_fingerprint:
        raise SheetPlanChanged()
    if result.error_count > 0:
        raise ChecksFailedDuringExport()

    # Written after the checks so it can state the numbers their sheet plan
    # resolved, and the test versions they passed -- the run does not carry
    # those yet (review F7; docs/design/2026-10-16-json-export-fields-design.md).
    json_export = JSONExporter.export(
        run, sheet_mismatches=result.sheet_mismatches, test_versions=result.test_versions,
    )
    val_json = ValidationReportJSON.export(run, result)
    val_pdf = ValidationReportPDF.export(run, result)
    if run_i5_direction(run) != i5_direction:
        raise I5DirectionChanged()
    return ss_v2, ss_v1, json_export, val_json, val_pdf, i5_direction


def _export_input_fingerprint(run: SequencingRun) -> str:
    """Stable hash of every run field that affects export output.

    DRAFT→READY pre-generates exports against the run state at the start of
    the request — that takes seconds (validation PDF). If a concurrent edit
    lands during that window we use this fingerprint to distinguish:

      * Trivial touch (only ``updated_at`` / ``updated_by`` changed) — the
        exports we just generated are still valid; apply them to the fresh
        instance and save against its own optimistic-lock token.
      * Material edit (a sample was added, run_cycles changed, …) — the
        exports are stale; refuse the transition with a clear message so the
        user can retry without an unexpected 409.

    Stripping the output fields named in _FINGERPRINT_IGNORED_KEYS keeps
    the fingerprint about
    *inputs* — those fields are output of the very transition we're trying
    to commit, so including them would always fingerprint-differ.
    """
    d = run.to_dict()
    for key in _FINGERPRINT_IGNORED_KEYS:
        d.pop(key, None)
    return hashlib.sha256(
        json.dumps(d, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


router = APIRouter(tags=["runs"])


# The run's version, as the setup page carries it: its updated_at. The page
# sends it with every save it makes; POST /runs/{id}/setup writes the whole
# form, so it refuses a version that is not the stored one — a tab left open
# wrote its old name and cycles over another window's, and every sample's
# OverrideCycles with them (review DI-06).
_SETUP_RUN_CHANGED = (
    "This run was changed in another window. Reload to see the latest version; "
    "nothing was saved."
)
_SETUP_NO_VERSION = (
    "This page did not send which version of the run it showed, so nothing was saved. "
    "Reload the page and try again."
)


def _run_version(run: SequencingRun) -> str:
    return run.updated_at.isoformat()


def _stale_setup_version(form, run: SequencingRun) -> Optional[Response]:
    """The refusal for a setup form that does not carry the stored run's
    version: 400 when it carries none, 409 when it carries another."""
    sent = form.get("run_version")
    if not isinstance(sent, str) or not sent:
        return Response(_SETUP_NO_VERSION, status_code=400)
    if sent != _run_version(run):
        raise ConflictError(_SETUP_RUN_CHANGED)
    return None


def _with_fresh_version(response: Response, form, run: SequencingRun) -> Response:
    """``response``, plus the version this save wrote, for the setup page to
    swap in out of band. Only for a request that carried a version: every
    other caller gets the answer it got before."""
    if "run_version" not in form:
        return response
    version_html = templates.env.get_template("wizard/_run_version.html").render(
        run=run, oob=True)
    body = response.body.decode() if getattr(response, "body", None) else ""
    return HTMLResponse(body + version_html, status_code=response.status_code,
                        headers={"Cache-Control": "no-store"})


_SETUP_SHOWN_DIFFERS = (
    "The page shows a setting the run does not have, so nothing was saved: its "
    "own save did not go through, or the run's settings changed since the page "
    "was opened. The run has {held}. Reload the page to see the run as it is, "
    "then make your change again.")


def _setup_page_shows_another_run(form, run: SequencingRun) -> Optional[Response]:
    """The refusal for a Continue / Back to Run whose page shows a setting the
    run does not hold.

    Each setup control saves on its own, and a save that was lost or refused
    (a reagent kit while an Override Cycles is typed by hand) leaves its new
    pick on the page while the run keeps the old one. The button sends what
    every control shows (hx-include of #run-setup-fields), so each is
    compared with the run before anything is saved: 400 when one is not sent
    exactly once, 409 naming what the run has when one differs (outside
    review 2026-11-06, finding 1). The page always sends the i5 workflow it
    stands for, in a hidden field when it shows no select
    (wizard/_i5_workflow_select.html), and no stored workflow means the
    standard one. The message says to reload: picking the value a select
    already shows sends nothing (outside review of 7c6fa41, findings 2 and 3).
    """
    names = i5_workflow_names(run.instrument_platform.value) or []
    i5_held = run.i5_workflow or (names[0] if names else "")
    shown = [
        ("instrument_platform", "Platform", run.instrument_platform.value,
         run.instrument_platform.value),
        ("flowcell_type", "Flowcell", run.flowcell_type, run.flowcell_type or "none set"),
        ("reagent_cycles", "Reagent Kit", str(run.reagent_cycles),
         f"{run.reagent_cycles} cycles"),
        ("i5_workflow", "i5 workflow", i5_held, i5_held),
    ]
    missing = [key for key, *_ in shown if key not in form]
    if missing:
        return Response(f"Missing field(s): {', '.join(missing)}", status_code=400)
    repeated = [key for key, *_ in shown if len(form.getlist(key)) != 1]
    if repeated:
        return Response(f"Sent more than once: {', '.join(repeated)}", status_code=400)
    differs = [f"{label}: {said}" for key, label, held, said in shown if form.get(key) != held]
    if differs:
        return Response(_SETUP_SHOWN_DIFFERS.format(held="; ".join(differs)), status_code=409)
    return None


# --- Simple mutation handlers (DRAFT-only via get_editable_run) ---

@router.post("/runs/{run_id}/name", response_class=HTMLResponse)
def update_run_name(
    request: Request,
    form: FormData = Depends(submitted_form),
    run: SequencingRun = Depends(get_editable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """POST /runs/{run_id}/name — update run name and description."""
    # Write only the fields that were sent: a missing field must not be
    # saved as "" over its current value.
    has_name = "run_name" in form
    has_description = "run_description" in form
    if not (has_name or has_description):
        return Response("Nothing to save", status_code=400)
    # The answer hands the page the version this save writes, so a save
    # from a page that showed another version must be refused first: a
    # stale tab's description save once gave that tab the current version,
    # and its Back to Run then wrote its old cycle counts over another
    # window's. A request that sends no version still saves.
    if "run_version" in form:
        if refusal := _stale_setup_version(form, run):
            return refusal

    with saving_run(run, ctx, request):
        if has_name:
            run.run_name = sanitize_string(form.get("run_name", ""), 256)
        if has_description:
            run.run_description = sanitize_string(form.get("run_description", ""), 4096)
    return _with_fresh_version(Response(""), form, run)


def _cycle_total_oob(run: SequencingRun) -> dict:
    """Context for sending the setup page's cycle total line out of band:
    an instrument or flowcell change can change the kit's cycle limit."""
    if not run.run_cycles:
        return {"cycle_total_oob": False}
    return {
        "cycle_total_oob": True,
        "run": run,
        "cycles": run.run_cycles,
        "kit_max_cycles": get_reagent_kit_max_cycles(run.instrument_platform, run.reagent_cycles),
    }


@router.post("/runs/{run_id}/instrument", response_class=HTMLResponse)
def update_instrument(
    request: Request,
    form: FormData = Depends(submitted_form),
    run: SequencingRun = Depends(get_editable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """POST /runs/{run_id}/instrument — change platform; return new flowcell
    and reagent-kit options.

    Rejects unknown platform values rather than silently keeping the
    previous one — silent fallback would let a stale UI submit a
    mistyped enum and the change would not take.
    """
    # Every setup save refuses a stale tab (the night run's Q2, 2026-10-13).
    if refusal := _stale_setup_version(form, run):
        return refusal
    instrument_platform = form.get("instrument_platform", "")

    matched = None
    for platform in InstrumentPlatform:
        if platform.value == instrument_platform:
            matched = platform
            break
    if matched is None:
        return Response(
            f"Unknown instrument platform: {instrument_platform!r}",
            status_code=400,
        )

    if not is_instrument_enabled_by_name(matched.value):
        # Only a page opened before an admin switched it off still offers it
        # (F27). HTTPException: the error handler escapes the message.
        raise HTTPException(status_code=400, detail=(
            f"{matched.value} is disabled by an administrator. The run still uses "
            f"{run.instrument_platform.value}. Reload the page to see the instruments "
            f"you can pick."
        ))

    workflows = i5_workflow_names(matched.value)
    if workflows is None:
        # Not among the synced instruments (spec 2026-10-04 group A2, §5).
        raise HTTPException(status_code=400, detail=(
            f"{no_settings_reason(matched.value)}. The run still uses "
            f"{run.instrument_platform.value}. Reload the page to see the instruments "
            f"you can pick."
        ))

    flowcells = get_flowcells_for_instrument(matched)
    with saving_run(run, ctx, request):
        run.instrument_platform = matched
        # The new instrument's standard i5 workflow (spec 2026-10-04 group A2, §3).
        run.i5_workflow = workflows[0] if workflows else ""
        if flowcells:
            run.flowcell_type = list(flowcells.keys())[0]
        else:
            run.flowcell_type = ""
        reagent_kits = get_reagent_kits_for_flowcell(matched, run.flowcell_type)
        if reagent_kits and run.reagent_cycles not in reagent_kits:
            run.reagent_cycles = reagent_kits[0]

    return _with_fresh_version(render(request, "wizard/_flowcell_select.html", {
        "run_id": run.id,
        "current": run.flowcell_type,
        "flowcells": flowcells,
        "kit_select_oob": True,
        "reagent_kits": reagent_kits,
        "reagent_cycles": run.reagent_cycles,
        "i5_select_oob": True,
        "i5_workflows": workflows,
        "i5_workflow": run.i5_workflow,
        **_cycle_total_oob(run),
    }), form, run)


@router.post("/runs/{run_id}/i5-workflow", response_class=HTMLResponse)
def update_i5_workflow(
    request: Request,
    form: FormData = Depends(submitted_form),
    run: SequencingRun = Depends(get_editable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """POST /runs/{run_id}/i5-workflow — pick the run's i5 workflow (spec
    2026-10-04 group A2, §3). Only a name the instrument lists is saved, as
    sent; anything else is refused and nothing is written."""
    # Every setup save refuses a stale tab (the night run's Q2, 2026-10-13).
    if refusal := _stale_setup_version(form, run):
        return refusal
    value = form.get("i5_workflow")
    if not isinstance(value, str):
        raise HTTPException(status_code=400, detail="No i5 workflow was sent. Nothing was saved.")
    instrument = run.instrument_platform.value
    workflows = i5_workflow_names(instrument) or []
    if value not in workflows:
        raise HTTPException(status_code=400, detail=(
            f"{value[:64]!r} is not an i5 workflow of {instrument} "
            f"(it has: {', '.join(workflows) or 'none'}). Nothing was saved."
        ))
    with saving_run(run, ctx, request):
        run.i5_workflow = value
    return _with_fresh_version(render(request, "wizard/_i5_workflow_select.html", {
        "run_id": run.id,
        "i5_workflows": workflows,
        "i5_workflow": run.i5_workflow,
    }), form, run)


@router.post("/runs/{run_id}/flowcell", response_class=HTMLResponse)
def update_flowcell(
    request: Request,
    form: FormData = Depends(submitted_form),
    run: SequencingRun = Depends(get_editable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """POST /runs/{run_id}/flowcell — change flowcell; return new reagent kit options.

    A submission with no ``flowcell_type`` is refused: writing the default ""
    over the run's flowcell would be a change nobody asked for (CLAUDE.md,
    partial updates). The select always sends its value.
    """
    # Every setup save refuses a stale tab (the night run's Q2, 2026-10-13).
    if refusal := _stale_setup_version(form, run):
        return refusal
    if "flowcell_type" not in form:
        return Response("No flowcell was sent. Nothing was saved.", status_code=400)
    flowcell_type = form.get("flowcell_type", "")
    if flowcell_type not in get_flowcells_for_instrument(run.instrument_platform):
        return Response(f"That flowcell is not one {run.instrument_platform.value} offers. "
                        "Nothing was saved.", status_code=400)

    reagent_kits = get_reagent_kits_for_flowcell(run.instrument_platform, flowcell_type)
    with saving_run(run, ctx, request):
        run.flowcell_type = flowcell_type
        if reagent_kits and run.reagent_cycles not in reagent_kits:
            run.reagent_cycles = reagent_kits[0]

    return _with_fresh_version(render(request, "wizard/_reagent_kit_select.html", {
        "run_id": run.id,
        "current": run.reagent_cycles,
        "reagent_kits": reagent_kits,
        **_cycle_total_oob(run),
    }), form, run)


@router.post("/runs/{run_id}/reagent-kit", response_class=HTMLResponse)
def update_reagent_kit(
    request: Request,
    form: FormData = Depends(submitted_form),
    run: SequencingRun = Depends(get_editable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """POST /runs/{run_id}/reagent-kit — change reagent kit; reset cycles to defaults.

    A submission with no ``reagent_cycles`` is refused: the default would be a
    1-cycle kit, which resets all four cycle counts and recomputes every
    sample's OverrideCycles — a typed UMI read would be lost (CLAUDE.md,
    partial updates). The select always sends its value. The counts go
    through ``_set_run_cycles``: a kit whose counts are the run's changes no
    sample, and other counts are refused while a value is typed by hand.
    """
    # Every setup save refuses a stale tab (the night run's Q2, 2026-10-13).
    if refusal := _stale_setup_version(form, run):
        return refusal
    if "reagent_cycles" not in form:
        return Response("No reagent kit was sent. Nothing was saved.", status_code=400)
    raw = form.get("reagent_cycles", "")
    offered = get_reagent_kits_for_flowcell(run.instrument_platform, run.flowcell_type)
    if (not isinstance(raw, str) or not re.fullmatch(r"[0-9]{1,4}", raw)
            or (offered and int(raw) not in offered)):
        return Response(f"That reagent kit is not one {run.instrument_platform.value} offers "
                        f"on the {run.flowcell_type} flowcell. Nothing was saved.", status_code=400)
    reagent_cycles = max(1, min(int(raw), 2000))

    defaults = get_default_cycles(reagent_cycles)
    kept_kit = run.reagent_cycles
    try:
        with saving_run(run, ctx, request):
            run.reagent_cycles = reagent_cycles
            _set_run_cycles(run, RunCycles(
                read1_cycles=defaults["read1"],
                read2_cycles=defaults["read2"],
                index1_cycles=defaults["index1"],
                index2_cycles=defaults["index2"],
            ))
    except TypedOverrideCyclesRefused as exc:
        return _typed_override_cycles_refusal(exc, kept=f"The run keeps the {kept_kit}-cycle kit. ")

    index_cycle_options = get_index_cycle_options()
    return _with_fresh_version(render(request, "wizard/_cycle_config_form.html", {
        "run": run,
        "cycles": run.run_cycles,
        "index_cycle_options": index_cycle_options,
        "kit_max_cycles": get_reagent_kit_max_cycles(run.instrument_platform, run.reagent_cycles),
    }), form, run)


_CYCLE_FIELDS = (
    ("read1_cycles", "Read 1"),
    ("read2_cycles", "Read 2"),
    ("index1_cycles", "Index 1"),
    ("index2_cycles", "Index 2"),
)
_MAX_CYCLES = 600


def _parse_run_cycles(form) -> RunCycles:
    """Read all four cycle counts, or raise ValueError naming the first one
    that is missing or not a whole number 0-600. Nothing is clamped or
    defaulted: a count the user did not see must never be saved.

    Read 1 must be at least 1. ``min="1"`` on the field never runs -- the
    fieldset is not a ``<form>``, and htmx validates only forms -- so typing
    0 was saved with a 200 and the run went Ready with ``Read1Cycles,0`` in
    its sheet (outside review of f490536, F2). Read 2 = 0 is a single-end
    run and stays allowed; so does an index of 0.
    """
    values = {}
    for key, label in _CYCLE_FIELDS:
        raw = form.get(key)
        raw = raw.strip() if isinstance(raw, str) else ""
        least = 1 if key == "read1_cycles" else 0
        if not raw:
            # The fieldset posts on every change, so a run with no counts
            # answers while the person is still typing the first one, and the
            # index fields are a dropdown: "a whole number from 0 to 600"
            # named nothing they can offer (review of 9fac120, P2-3).
            raise ValueError(f"{label} cycles is not set. Set all four cycle counts; "
                             "they are saved together.")
        if not re.fullmatch(r"[0-9]{1,4}", raw) or not least <= int(raw) <= _MAX_CYCLES:
            message = (f"{label} cycles must be a whole number from {least} "
                       f"to {_MAX_CYCLES}.")
            if key == "read1_cycles":
                message = (f"{label} cycles must be a whole number from 1 to {_MAX_CYCLES}: "
                           "a run with no Read 1 has nothing to sequence.")
            raise ValueError(message)
        values[key] = int(raw)
    return RunCycles(**values)


# MongoDB refuses a document over 16 MiB, and every export of a Ready run
# lives inside the run document (the validation report's PDF as base64).
# Measured by the verifier on real mongo:7: 96 different samples per lane on
# an 8-lane flowcell is 18.9 MB, and the save failed with DocumentTooLarge
# after the full export time -- a bare 500 in the error banner, no audit row,
# and nothing saying what to change. The size is now measured before the
# save. The margin covers the _id the repository adds and the updated_at and
# updated_by that touch() writes after this check. (Outside review of
# f490536, F6: the interim refusal. Storing the exports outside the run
# document is a separate change, planned, not made here.)
_MAX_RUN_DOCUMENT = 16 * 1024 * 1024
_RUN_DOCUMENT_MARGIN = 64 * 1024


class ReadyDocumentTooBig(Exception):
    """Raised inside ``saving_run``, so nothing is saved."""

    def __init__(self, size: int):
        super().__init__("Ready document too big")
        self.size = size


def _ready_document_size(run: SequencingRun) -> int:
    """The length of the BSON the repository would write for this run."""
    doc = run.to_dict()
    doc["_id"] = run.id
    return len(BSON.encode(doc))


def _set_ready_fields(run: SequencingRun, manifest: dict, validation_result,
                      i5_direction, ss_v2, stored_v1) -> None:
    """What a Ready run carries besides its status: the manifest of its files,
    assigned whole (never merged into one already there, so a Ready run names
    exactly the files this Mark Ready stored); why it has no v1 sheet, when
    the checks that let it through say so (spec 2026-10-05 group A3, §3); the
    exact test versions the checks used (spec 2026-10-07 group A4, §3); and
    of the sheets stored, the texts that were written, which the run no
    longer holds (the user's request, 2026-10-13). One function for the
    measured copy and the saved run, so the two carry the same fields."""
    run.exports = manifest
    run.samplesheet_v1_withheld = validation_result.v1_sheet_withheld
    run.test_versions_used = list(validation_result.test_versions)
    run.sheet_targets = sheet_targets(
        run.instrument_platform.value, i5_direction, ss_v2, stored_v1,
        has_i5=any(s.index2_sequence for s in run.samples),
    )


def _ready_document_size_before_files(run: SequencingRun, files: dict, validation_result,
                                      i5_direction, ss_v2, stored_v1) -> int:
    """The size of the Ready document this run would be, measured before any
    file is written: on a copy, with a manifest of the shape the real one
    takes (the margin covers the few bytes a real id or size may differ by).
    Measured only after the files, a document that would not fit left five
    records each attempt in a collection never pruned (review 2026-10-28,
    lifecycle)."""
    trial = SequencingRun.from_dict(run.to_dict())
    trial.status = RunStatus.READY
    stand_in = {}
    for kind, content in files.items():
        if content is not None:
            raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
            stand_in[kind] = {"id": "0" * 32, "sha256": "0" * 64, "size": len(raw)}
    _set_ready_fields(trial, stand_in, validation_result, i5_direction, ss_v2, stored_v1)
    return _ready_document_size(trial)


def _ready_document_refusal(request: Request, run: SequencingRun, size: int,
                            files_left: dict) -> Response:
    """The audit row and the answer for a Ready document that will not fit."""
    audit(
        "run.status.denied",
        actor=get_username(request),
        target=run.id,
        outcome="denied",
        reason="ready_document_too_large",
        attempted_status=RunStatus.READY.value,
        document_bytes=size,
        **_files_left(files_left),
    )
    return HTMLResponse(
        templates.env.get_template("runs/_ready_refused.html").render(
            run=run, messages=[_ready_document_too_big_message(size)],
            # Not a validation refusal: no sample is marked, and the same
            # run reports zero errors on the validation page (review of
            # 9fac120, P2-1).
            heading="Cannot mark ready: this run's exports are too large to store.",
            sample_errors=False,
        ),
        headers={
            "Cache-Control": "no-store",
            "HX-Retarget": "#ready-message",
            "HX-Reswap": "innerHTML",
        },
    )


def _ready_document_too_big_message(size: int) -> str:
    return (
        f"This run's Ready record would be {size / 1024 / 1024:.1f} MB, and SeqSetup "
        f"stores at most {_MAX_RUN_DOCUMENT // 1024 // 1024} MB for one run. This is a "
        "limit of SeqSetup, not a problem with the run. Nothing was saved and the run is "
        "still a Draft. Tell your SeqSetup administrator."
    )
    # No advice to change the run: splitting it costs another sequencing run,
    # and how samples go on lanes is the lab's design, not something to bend to
    # this limit (the user's decision, 2026-10-16). The real fix stores the
    # exports outside the run document.


class TypedOverrideCyclesRefused(Exception):
    """Raised by ``_set_run_cycles`` inside ``saving_run``, so nothing is
    saved. Each route answers it with ``_typed_override_cycles_refusal``: a
    plain 400, which app.js writes into the error banner. An HTTPException's
    answer is aimed at the banner too, but the cycle fields' ``hx-select``
    keeps only ".cycle-total" from it, and the banner stayed empty."""

    def __init__(self, samples):
        super().__init__("Override Cycles typed by hand")
        self.samples = samples


def _typed_override_cycles_refusal(exc: TypedOverrideCyclesRefused, kept: str = "") -> Response:
    """The 400 for a cycle change refused while samples have an Override
    Cycles that is not the calculated one. Names five, then counts the rest;
    the names come last, so a long one cannot push the rest off the banner
    (app.js shows 300 characters)."""
    names = [sample.sample_id or sample.id for sample in exc.samples]
    shown = ", ".join(names[:5]) + (f", and {len(names) - 5} more" if len(names) > 5 else "")
    return Response(
        f"Nothing was saved. {len(names)} sample(s) have an Override Cycles that is not "
        f"the calculated one (typed by hand, or left by a cleared index), and new cycles "
        f"would replace it. Set them to Auto, change the cycles, then retype the values. "
        f"{kept}Samples: {shown}",
        status_code=400, media_type="text/plain",
    )


def _set_run_cycles(run: SequencingRun, run_cycles: RunCycles) -> None:
    """Apply cycle counts. Every sample's OverrideCycles is recomputed only
    when the counts change: re-saving the same counts must not wipe
    overrides the user set by hand. A change is refused while any sample has
    one that is not the calculated one, which the recompute would replace
    with no word (found 2026-10-15): raises TypedOverrideCyclesRefused."""
    if run.run_cycles == run_cycles:
        return
    typed = CycleCalculator.samples_with_typed_override_cycles(run)
    if typed:
        raise TypedOverrideCyclesRefused(typed)
    run.run_cycles = run_cycles
    CycleCalculator.update_all_sample_override_cycles(run)


@router.post("/runs/{run_id}/cycles", response_class=HTMLResponse)
def update_cycles(
    request: Request,
    form: FormData = Depends(submitted_form),
    run: SequencingRun = Depends(get_editable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """POST /runs/{run_id}/cycles — update cycle configuration.

    All four counts are required; a missing or invalid one is a 400 and
    nothing is saved. Returns the re-rendered cycle form (new total).
    """
    # Every setup save refuses a stale tab (the night run's Q2, 2026-10-13).
    if refusal := _stale_setup_version(form, run):
        return refusal
    try:
        run_cycles = _parse_run_cycles(form)
    except ValueError as exc:
        return Response(str(exc), status_code=400)

    try:
        with saving_run(run, ctx, request):
            _set_run_cycles(run, run_cycles)
    except TypedOverrideCyclesRefused as exc:
        return _typed_override_cycles_refusal(exc)

    return _with_fresh_version(render(request, "wizard/_cycle_config_form.html", {
        "run": run,
        "cycles": run.run_cycles,
        "index_cycle_options": get_index_cycle_options(),
        "kit_max_cycles": get_reagent_kit_max_cycles(run.instrument_platform, run.reagent_cycles),
    }), form, run)


@router.post("/runs/{run_id}/setup", response_class=HTMLResponse)
def update_setup(
    request: Request,
    form: FormData = Depends(submitted_form),
    run: SequencingRun = Depends(get_editable_run),
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """POST /runs/{run_id}/setup — save the setup page's name, description
    and cycles together (its Continue / Back button), so a value typed just
    before leaving is never lost. All or nothing: any missing or invalid
    field is a 400 and nothing is saved, and a page showing an instrument,
    flowcell, reagent kit or i5 workflow the run does not hold is a 409
    (``_setup_page_shows_another_run``).
    """
    missing = [key for key in ("run_name", "run_description") if key not in form]
    if missing:
        return Response(f"Missing field(s): {', '.join(missing)}", status_code=400)
    if refusal := _stale_setup_version(form, run):
        return refusal
    if refusal := _setup_page_shows_another_run(form, run):
        return refusal
    try:
        run_cycles = _parse_run_cycles(form)
    except ValueError as exc:
        return Response(str(exc), status_code=400)
    run_name = sanitize_string(form.get("run_name", ""), 256)
    run_description = sanitize_string(form.get("run_description", ""), 4096)

    try:
        with saving_run(run, ctx, request):
            run.run_name = run_name
            run.run_description = run_description
            _set_run_cycles(run, run_cycles)
    except TypedOverrideCyclesRefused as exc:
        return _typed_override_cycles_refusal(exc)
    return _with_fresh_version(Response(""), form, run)


# --- update_status: cross-status transitions (uses get_archivable_run) ---

def _files_left(manifest: dict) -> dict:
    """The files this Mark Ready already wrote, for a refusal's audit row.

    A refusal after the files were written leaves them referenced by nothing,
    and ``run_exports`` is never pruned, so each refusal names what it left
    (the spec's "logged with the run id"; review 1, P2-1). Empty before the
    write, and for every transition that writes nothing."""
    if not manifest:
        return {}
    return {"export_files": [entry["id"] for entry in manifest.values()]}


@contextmanager
def _naming_the_files_if_it_fails(request: Request, run_id: str, new_status: RunStatus,
                                  written: dict):
    """Around every step between the files being written and the run saved.
    A refusal there writes its own audit row, which names the files; an
    error wrote none, so a database error at the last save answered 500 and
    left five files only a log line named (outside review of 1ce4689,
    finding 6). An error raised here writes the row first and then goes on
    to its handler as before. Without files -- every other transition --
    nothing is written.

    The row is ``run.status.failed`` with the outcome ``unknown``, not a
    refusal: an error at the save may come after the database applied it,
    and a Ready run serving these files was recorded as denied (outside
    review of 5e657ee, finding 1). The run's own status says which it is."""
    try:
        yield
    except (ConflictError, InstrumentRecordError, SyncedInstrumentsUnusable):
        raise       # a refusal: its own row names the files
    except Exception:
        if written:
            audit(
                "run.status.failed",
                actor=get_username(request),
                target=run_id,
                outcome="unknown",
                reason="failed_after_export_files_written",
                attempted_status=new_status.value,
                **_files_left(written),
            )
        raise


@contextmanager
def _denied_if_instruments_unusable(request: Request, run: SequencingRun, new_status: RunStatus,
                                    written: Optional[dict] = None):
    """Mark Ready stops when the synced instrument records cannot be used:
    audit the refusal, then let the error reach its handler (spec 2026-10-04
    group A2, §5). Nothing has been saved at these points."""
    try:
        yield
    except (InstrumentRecordError, SyncedInstrumentsUnusable):
        audit(
            "run.status.denied",
            actor=get_username(request),
            target=run.id,
            outcome="denied",
            reason="synced_instruments_unusable",
            attempted_status=new_status.value,
            **_files_left(written or {}),
        )
        raise


def _refused_while_a_sync_is_writing(
    request: Request, run: SequencingRun, ctx: AppContext, new_status: RunStatus,
    written: Optional[dict] = None,
) -> None:
    """Mark Ready waits while a config sync's writes have not finished: the
    profiles and instrument records may be partly written (outside review of
    7f858e0, finding 4). Nothing has been saved at these points."""
    note = ctx.profile_sync_config_repo.writing_note()
    if note is None:
        return
    audit(
        "run.status.denied",
        actor=get_username(request),
        target=run.id,
        outcome="denied",
        reason="config_sync_unfinished",
        attempted_status=new_status.value,
        **_files_left(written or {}),
    )
    raise ConflictError(unfinished_sync_message(note["since"], note["collections"]))


_SETTINGS_CHANGED_DURING_EXPORT = (
    "The profiles or instrument settings changed while the exports were being generated, so "
    "the Sample Sheet might not match what was checked. The run is still a Draft. Mark it "
    "Ready again."
)


@router.post("/runs/{run_id}/status/{status}", response_class=HTMLResponse)
def update_status(
    request: Request,
    status: str,
    # Before the run is loaded: the saves in line land first.
    _saves_in_line: None = Depends(wait_for_run_turn),
    run: SequencingRun = Depends(get_archivable_run),
    ctx: AppContext = Depends(get_ctx),
    confirmed_at: Annotated[Optional[str], Form(alias="color_balance_confirmed_at")] = None,
    confirmed_lanes: Annotated[Optional[str], Form(alias="color_balance_lanes")] = None,
    empty_confirmed_at: Annotated[
        Optional[str], Form(alias="lanes_without_samples_confirmed_at")] = None,
    empty_confirmed_lanes: Annotated[Optional[str], Form(alias="lanes_without_samples")] = None,
    run_version: Annotated[Optional[str], Form()] = None,
) -> Response:
    """POST /runs/{run_id}/status/{status} — transition run status.

    Pre-generates Sample Sheet v2/v1, JSON, validation JSON+PDF on
    DRAFT->READY transition BEFORE flipping the status — a failure
    leaves the run in its current state, no half-mutated READY run
    persists.

    For DRAFT->READY, validation is run in real time. If errors are
    present the transition is refused with an inline error message
    returned via HX-Retarget to #ready-message.

    A plain ``def``, so Starlette runs it on a side worker: drawing the
    report's charts takes up to two minutes for a large run, and on the
    event loop it held up every other request (the user's choice "Side
    worker", 2026-10-14).
    """
    try:
        new_status = RunStatus(status)
    except ValueError:
        return Response(f"Invalid status: {status}", status_code=400)

    if err := check_status_transition(run.status, new_status):
        return err
    if new_status == RunStatus.ARCHIVED and (
            refusal := archive_version_refusal(run_version, run)):
        return refusal
    if new_status == RunStatus.READY:
        # Only the person editing the Draft marks it Ready.
        require_edit_lock(run, ctx, request)
        _refused_while_a_sync_is_writing(request, run, ctx, new_status)
        # A sync that starts and finishes between the two note checks leaves
        # no note at either, but bumps this (review P2-1, 2026-10-14).
        inputs_at_start = validation_inputs_version()

    color_balance_lanes: list[int] = []
    empty_lanes: list[int] = []
    if new_status == RunStatus.READY:
        with _denied_if_instruments_unusable(request, run, new_status):
            validation_result = ValidationService.validate_run(
                run,
                test_profile_repo=ctx.test_profile_repo,
                app_profile_repo=ctx.app_profile_repo,
                instrument_config=ctx.instrument_config,
            )
        if validation_result.error_count > 0:
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="validation_failed",
                attempted_status=new_status.value,
                error_count=validation_result.error_count,
            )
            return HTMLResponse(
                templates.env.get_template("runs/_ready_refused.html").render(
                    run=run, messages=error_messages(validation_result),
                ),
                headers={
                    "Cache-Control": "no-store",
                    "HX-Retarget": "#ready-message",
                    "HX-Reswap": "innerHTML",
                },
            )

        color_balance_lanes = validation_result.color_balance_error_lanes
        if color_balance_lanes:
            # Poor color balance costs read quality in a lane but does not
            # mix up patients, and one-sample lanes almost always show it —
            # so ask, and record the answer (spec 2026-09-27, F13). The
            # answer counts only for the run version and lanes shown.
            shown = ",".join(str(lane) for lane in color_balance_lanes)
            confirmed = (
                confirmed_at == run.updated_at.isoformat()
                and confirmed_lanes == shown
            )
            if not confirmed:
                audit(
                    "run.status.denied",
                    actor=get_username(request),
                    target=run.id,
                    outcome="denied",
                    reason="color_balance_unconfirmed",
                    attempted_status=new_status.value,
                    color_balance_lanes=color_balance_lanes,
                )
                return HTMLResponse(
                    templates.env.get_template("runs/_ready_color_balance.html").render(
                        run=run, lanes=color_balance_lanes, lanes_value=shown,
                    ),
                    headers={
                        "Cache-Control": "no-store",
                        "HX-Retarget": "#ready-message",
                        "HX-Reswap": "innerHTML",
                    },
                )

        empty_lanes = validation_result.lanes_without_samples
        if empty_lanes:
            # The sheet names no sample on these lanes, so no read from them
            # can be assigned to a sample. A lane may be left empty on
            # purpose, so ask rather than refuse, as for color balance; the
            # answer counts only for the run version and lanes shown (design
            # note docs/design/2026-10-17-lanes-without-samples-design.md).
            shown = ",".join(str(lane) for lane in empty_lanes)
            confirmed = (
                empty_confirmed_at == run.updated_at.isoformat()
                and empty_confirmed_lanes == shown
            )
            if not confirmed:
                audit(
                    "run.status.denied",
                    actor=get_username(request),
                    target=run.id,
                    outcome="denied",
                    reason="lanes_without_samples_unconfirmed",
                    attempted_status=new_status.value,
                    lanes_without_samples=empty_lanes,
                )
                # Asked after the color balance question, so its form sends
                # that answer back too.
                return HTMLResponse(
                    templates.env.get_template("runs/_ready_lanes_without_samples.html").render(
                        run=run, lanes=empty_lanes, lanes_value=shown,
                        color_balance_value=",".join(str(lane) for lane in color_balance_lanes),
                    ),
                    headers={
                        "Cache-Control": "no-store",
                        "HX-Retarget": "#ready-message",
                        "HX-Reswap": "innerHTML",
                    },
                )

    previous_status = run.status.value

    # Pre-compute exports BEFORE touching run.status so that a failure
    # leaves the run in its current state (no half-mutated READY run persisted).
    new_ss_v2 = None
    new_json = None
    new_ss_v1 = None
    new_val_json = None
    new_val_pdf = None
    new_i5_direction = None
    new_exports: dict = {}
    stored_v1 = None
    if new_status == RunStatus.READY:
        try:
            with _denied_if_instruments_unusable(request, run, new_status):
                new_ss_v2, new_ss_v1, new_json, new_val_json, new_val_pdf, new_i5_direction = (
                    _pregenerate_exports(
                        run, ctx,
                        plan_fingerprint=validation_result.sheet_plan_fingerprint or None,
                    )
                )
        except (InstrumentRecordError, SyncedInstrumentsUnusable):
            raise
        except SheetPlanChanged as e:
            # A sync changed a profile between the checks and the writing
            # (spec 2026-10-05 group A3, §1): nothing is stored. The cache is
            # cleared so the next Mark Ready checks the profiles stored now,
            # even when the sync stopped before it cleared the cache.
            clear_validation_cache()
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="profiles_changed_during_export",
                attempted_status=new_status.value,
            )
            raise ConflictError(str(e))
        except I5DirectionChanged as e:
            # A sync changed the instrument's i5 settings while the exports
            # were written (review, 2026-10-13): nothing is stored.
            clear_validation_cache()
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="i5_settings_changed_during_export",
                attempted_status=new_status.value,
            )
            raise ConflictError(str(e))
        except ChecksFailedDuringExport as e:
            # The report's own check found an error (review P3-2,
            # 2026-10-13): nothing is stored.
            clear_validation_cache()
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="checks_failed_during_export",
                attempted_status=new_status.value,
            )
            raise ConflictError(str(e))
        except SheetPlanProblem as e:
            logger.error(f"Failed to generate exports for run {run.id}: {e}")
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="sheet_plan_problem",
                attempted_status=new_status.value,
            )
            return Response("Failed to generate exports", status_code=500)
        except Exception:
            logger.error(f"Failed to generate exports for run {run.id}", exc_info=True)
            return Response("Failed to generate exports", status_code=500)

        # Each file goes into its own record (services/run_exports.py), and
        # the run will carry only the manifest. Measured first, so a file
        # that cannot be stored refuses the transition before anything is
        # written; then written and read straight back, so the run never goes
        # Ready naming a file that cannot be served
        # (docs/design/2026-10-16-export-files-own-records-design.md).
        stored_v1 = (
            new_ss_v1 if new_ss_v1 is not None and not validation_result.v1_sheet_withheld
            else None
        )
        files = {
            "samplesheet_v2": new_ss_v2,
            "samplesheet_v1": stored_v1,
            "json": new_json,
            "validation_json": new_val_json,
            "validation_pdf": new_val_pdf,
        }
        # The Ready document is measured before any file is written, as each
        # file is: refused here, nothing is left behind.
        document_size = _ready_document_size_before_files(
            run, files, validation_result, new_i5_direction, new_ss_v2, stored_v1)
        if document_size > _MAX_RUN_DOCUMENT - _RUN_DOCUMENT_MARGIN:
            return _ready_document_refusal(request, run, document_size, {})
        # Filled in as each file is stored, so every refusal below names what
        # this attempt left in an insert-only collection (CLAUDE.md,
        # ``_files_left``; review LIFECYCLE-1).
        files_written: dict = {}
        try:
            new_exports = write_exports(
                ctx, run, files,
                actor=get_username(request),
                written=files_written,
            )
        # The two arms below are raised before the first insert (every record
        # is measured first), so _files_left is empty there by the design, not
        # by chance; the two after them can name files.
        except ExportFileTooBig as too_big:
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="export_file_too_large",
                attempted_status=new_status.value,
                kind=too_big.kind,
                file_bytes=too_big.size,
                **_files_left(files_written),
            )
            return HTMLResponse(
                templates.env.get_template("runs/_ready_refused.html").render(
                    run=run,
                    messages=[export_file_too_big_message(too_big.kind, too_big.size)],
                    # Not a validation refusal: no sample is marked, and the
                    # same run reports zero errors on the validation page.
                    heading="Cannot mark ready: one of this run's exports is too large to store.",
                    sample_errors=False,
                ),
                headers={
                    "Cache-Control": "no-store",
                    "HX-Retarget": "#ready-message",
                    "HX-Reswap": "innerHTML",
                },
            )
        except ExportFileMissing as nothing_to_store:
            logger.error(
                "Run %s: nothing to store for %s; the run is still a Draft",
                run.id, ", ".join(nothing_to_store.kinds),
            )
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="export_file_missing",
                attempted_status=new_status.value,
                kinds=list(nothing_to_store.kinds),
                **_files_left(files_written),
            )
            return Response(
                "One of this run's files came out empty, so it is still a Draft. Nothing "
                "of it is served. Tell your SeqSetup administrator.",
                status_code=500,
            )
        except ExportFileNotStored as not_stored:
            logger.error(
                "Run %s: its %s did not read back as written; the run is still a Draft (%s)",
                run.id, not_stored.kind, not_stored.why,
            )
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="export_file_not_stored",
                attempted_status=new_status.value,
                kind=not_stored.kind,
                **_files_left(files_written),
            )
            return Response(
                "This run's files were not stored as they were written, so it is still a "
                "Draft. Nothing of it is served. Tell your SeqSetup administrator.",
                status_code=500,
            )
        except Exception:
            # A write that failed for any other reason (the database went
            # away mid-insert): the same answer, named in the log and in the
            # audit trail rather than a bare 500 nobody can place.
            logger.error("Run %s: its files could not be written; the run is still a Draft",
                         run.id, exc_info=True)
            audit(
                "run.status.denied",
                actor=get_username(request),
                target=run.id,
                outcome="denied",
                reason="export_files_not_written",
                attempted_status=new_status.value,
                **_files_left(files_written),
            )
            return Response(
                "This run's files could not be stored, so it is still a Draft. Nothing of "
                "it is served. Tell your SeqSetup administrator.",
                status_code=500,
            )

    # From here to the save every way out but the Ready run names the files
    # just written: a refusal in its own audit row, an error in this one's.
    # The size refusal is answered after the block: an error drawing its
    # answer wrote a second row for one attempt (outside review of 5e657ee,
    # finding 3).
    too_big_size = None
    with _naming_the_files_if_it_fails(request, run.id, new_status, new_exports):
        # On DRAFT→READY, re-fetch the run right before save so the optimistic-
        # lock token reflects the freshest version. Export generation above
        # took multiple seconds; without this refresh, any unrelated touch
        # during that window (background sync, another tab) turns the user's
        # multi-second action into a 409. The fingerprint comparison ensures
        # we only carry forward exports onto fresh state if the fresh state
        # would have produced byte-identical exports — anything that affects
        # export output is refused with a specific message instead.
        if new_status == RunStatus.READY:
            fingerprint_initial = _export_input_fingerprint(run)
            fresh = ctx.run_repo.get_by_id(run.id)
            if fresh is None:
                # The files are written and nothing will name them: this row
                # does (outside review of 8d8afb8, finding 3).
                audit(
                    "run.status.denied",
                    actor=get_username(request),
                    target=run.id,
                    outcome="denied",
                    reason="run_deleted_during_export",
                    attempted_status=new_status.value,
                    **_files_left(new_exports),
                )
                raise ConflictError(
                    f"Run {run.id} was deleted while its exports were being "
                    "generated. The Mark Ready transition has been refused."
                )
            if _export_input_fingerprint(fresh) != fingerprint_initial:
                audit(
                    "run.status.denied",
                    actor=get_username(request),
                    target=run.id,
                    outcome="denied",
                    reason="concurrent_edit_during_export",
                    attempted_status=new_status.value,
                    **_files_left(new_exports),
                )
                raise ConflictError(
                    "This run was edited by another user (or session) while its "
                    "exports were being generated. The Mark Ready transition was "
                    "refused so the saved snapshot would not reflect stale state. "
                    "Refresh the page and try again."
                )
            # Same content, possibly newer token — adopt the fresh instance.
            run = fresh

            # The instrument may have been switched off while the exports were
            # being generated. Read the switch from the database, not the
            # in-process cache (spec 2026-09-28 group 1c, F27, review P2).
            with _denied_if_instruments_unusable(
                    request, run, new_status, new_exports), reading_synced_records():
                definition = ctx.instrument_definition_repo.get_by_name(run.instrument_platform.value)
            if definition is not None and not definition.enabled:
                audit(
                    "run.status.denied",
                    actor=get_username(request),
                    target=run.id,
                    outcome="denied",
                    reason="instrument_disabled_during_export",
                    attempted_status=new_status.value,
                    **_files_left(new_exports),
                )
                raise ConflictError(
                    f"{run.instrument_platform.value} was disabled by an administrator "
                    "while the exports were being generated. The run is still a Draft. "
                    "Pick another instrument in Run Setup."
                )

        if new_status == RunStatus.READY:
            # The exports took seconds: someone may have taken over meanwhile
            # (review P3-2, 2026-10-13). Only the editor marks the run Ready.
            try:
                edit_locks.require(ctx.edit_lock_repo, run.id, get_username(request))
            except EditLockRefused as e:
                audit(
                    "run.status.denied",
                    actor=get_username(request),
                    target=run.id,
                    outcome="denied",
                    reason="edit_lock_lost",
                    attempted_status=new_status.value,
                    **_files_left(new_exports),
                )
                raise ConflictError(str(e))
            # A sync may have started writing while the exports were made.
            _refused_while_a_sync_is_writing(request, run, ctx, new_status, new_exports)
            if validation_inputs_version() != inputs_at_start:
                audit(
                    "run.status.denied",
                    actor=get_username(request),
                    target=run.id,
                    outcome="denied",
                    reason="settings_changed_during_export",
                    attempted_status=new_status.value,
                    **_files_left(new_exports),
                )
                raise ConflictError(_SETTINGS_CHANGED_DURING_EXPORT)

        # A Ready record that will not fit is refused here rather than by the
        # driver with a bare 500 after the full export time (F6).
        try:
            with saving_run(run, ctx, request):
                run.status = new_status
                if new_status == RunStatus.READY:
                    _set_ready_fields(run, new_exports, validation_result,
                                      new_i5_direction, new_ss_v2, stored_v1)
                    # Everything the Ready run will carry is on it now: measure it
                    # again before saving_run saves (it was measured before the
                    # files with a stand-in manifest), and refuse rather than let
                    # the driver answer DocumentTooLarge with a bare 500 (F6).
                    document_size = _ready_document_size(run)
                    if document_size > _MAX_RUN_DOCUMENT - _RUN_DOCUMENT_MARGIN:
                        raise ReadyDocumentTooBig(document_size)
                elif new_status == RunStatus.DRAFT:
                    # READY→DRAFT puts the run back into the editable pool. Clear
                    # pre-generated exports so a subsequent re-promotion never
                    # adopts blobs from before the edit cycle that brought the
                    # run back to DRAFT. READY→ARCHIVED retains the exports —
                    # archived runs are read-only snapshots whose exports must
                    # remain accessible via the API surface.
                    run.exports = {}
                    run.samplesheet_v1_withheld = ""
                    run.test_versions_used = []
                    run.sheet_targets = {}
        except ReadyDocumentTooBig as too_big:
            too_big_size = too_big.size
        except ConflictError:
            # The save lost the run's version check (or the run went) after the
            # last read above. The run stays a Draft; the files written for it
            # were named only in a log line (outside review of 8d8afb8, finding 3).
            if new_status == RunStatus.READY:
                audit(
                    "run.status.denied",
                    actor=get_username(request),
                    target=run.id,
                    outcome="denied",
                    reason="run_changed_before_save",
                    attempted_status=new_status.value,
                    **_files_left(new_exports),
                )
            raise
    if too_big_size is not None:
        return _ready_document_refusal(request, run, too_big_size, new_exports)

    # The lock first, then the row, in a finally: a row written before the
    # lock let a newer lock land while it was written, and this request then
    # deleted or replaced it (outside review of 4f97744, finding 1); an error
    # freeing or granting the lock still leaves the row saying the run
    # changed (outside review of 5e657ee, finding 2).
    try:
        if new_status == RunStatus.READY:
            edit_locks.release(ctx.edit_lock_repo, run.id)
        elif new_status == RunStatus.DRAFT:
            # Whoever sends it back to Draft edits it first.
            user = request.scope.get("auth")
            if user:
                edit_locks.grant(ctx.edit_lock_repo, run.id, user)
    finally:
        audit(
            # An archive is run.archived whichever button made it: the dashboard's
            # writes that, and the guide lists run.status.changed for Mark Ready
            # and back to Draft (review 2026-10-28, lifecycle).
            "run.archived" if new_status == RunStatus.ARCHIVED else "run.status.changed",
            actor=get_username(request),
            target=run.id,
            from_status=previous_status,
            to_status=new_status.value,
            **({"color_balance_accepted_lanes": color_balance_lanes} if color_balance_lanes else {}),
            **({"lanes_without_samples_accepted": empty_lanes} if empty_lanes else {}),
            # The exact test versions, kept after READY→DRAFT clears the run's
            # copy (spec 2026-10-07 group A4, §3).
            **({"test_versions": run.test_versions_used} if new_status == RunStatus.READY else {}),
            # The files it made Ready, by record id and SHA-256: Return to Draft
            # clears the manifest, and nothing permanent then said which records
            # the run served (review 2026-10-28, lifecycle).
            **({"exports": {kind: {"id": entry["id"], "sha256": entry["sha256"]}
                            for kind, entry in run.exports.items()}}
               if new_status == RunStatus.READY else {}),
        )

    test_profiles = offered_tests(ctx.test_profile_repo.list_all())
    index_kits = ctx.index_kit_repo.list_all()
    num_lanes = get_lanes_for_flowcell(run.instrument_platform, run.flowcell_type)
    edit_lock = (edit_locks.state(ctx.edit_lock_repo, run.id, get_username(request))
                 if run.status == RunStatus.DRAFT else None)
    is_editable = bool(edit_lock and edit_lock.mine)
    has_v1 = SampleSheetV1Exporter.supports(run.instrument_platform)
    sample_api_cfg = ctx.sample_api_config
    sample_api_enabled = bool(sample_api_cfg and sample_api_cfg.enabled and sample_api_cfg.base_url)

    # Out-of-band swaps update the export panel and sample table without a
    # full page reload. HTMX needs the hx-swap-oob attribute on the
    # response fragments themselves.
    status_html = templates.env.get_template("runs/_run_status_bar.html").render(run=run, edit_lock=edit_lock)
    export_html = templates.env.get_template("runs/_export_panel.html").render(run=run, has_v1=has_v1, oob=True)
    section_html = templates.env.get_template("runs/_sample_section.html").render(
        run=run, index_kits=index_kits, test_profiles=test_profiles,
        num_lanes=num_lanes, is_editable=is_editable,
        sample_api_enabled=sample_api_enabled, oob=True,
        chosen_kit_id=selected_kit_id(request),
    )
    ready_html = templates.env.get_template("runs/_ready_message.html").render(oob=True)
    # The setup panel too: its Edit setup link is shown only to whoever holds
    # the draft's edit lock, so a Ready run kept offering it until a reload.
    # Following it only bounced -- routes/wizard.py redirects a non-Draft run
    # away from the setup page -- but the page offered a step it could not
    # take (2026-10-18 batch, step 6). The context comes from the one builder
    # the run page uses, so the two renderings cannot drift.
    config_html = templates.env.get_template("runs/_run_config_panel.html").render(
        **setup_panel_context(run, is_editable=is_editable, oob=True))
    return HTMLResponse(
        status_html + export_html + section_html + ready_html + config_html,
        headers={"Cache-Control": "no-store"})


_HISTORY_PAGE = 50


@router.get("/runs/{run_id}/history", response_class=HTMLResponse)
def run_history(
    request: Request,
    run_id: str,
    before_ts: str = "",
    before_id: str = "",
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """GET /runs/{run_id}/history — read-only change-history panel (any status)."""
    run = ctx.run_repo.get_by_id(run_id)
    if run is None:
        return Response("Run not found", status_code=404)

    # A keyset cursor is both-or-neither. A half cursor is malformed input —
    # reject it rather than silently re-serving page 1 (clinical default: never
    # silently discard a paging request and hand back the wrong page).
    if bool(before_ts) != bool(before_id):
        return Response("Invalid pagination cursor", status_code=400)

    entries = ctx.run_history_repo.list_by_run(
        run_id,
        limit=_HISTORY_PAGE + 1,
        before_ts=before_ts or None,
        before_id=before_id or None,
    )
    has_more = len(entries) > _HISTORY_PAGE
    entries = entries[:_HISTORY_PAGE]

    next_ts = next_id = None
    if has_more and entries:
        next_ts, next_id = entries[-1].cursor()

    show_baseline = (not has_more) and (
        not entries or entries[-1].kind != "created"
    )

    return render(request, "runs/_history_list.html", {
        "run": run,
        "entries": entries,
        "next_ts": next_ts,
        "next_id": next_id,
        "show_baseline": show_baseline,
    })
