"""Validation routes — page render only.

Migrated to APIRouter. The four tab contents (Issues, Heatmaps,
Color Balance, Dark Cycles) are pre-rendered to HTML strings by
Jinja2 partial templates and injected into the page template via
|safe. Alpine x-shows the active tab — no network round-trip per tab.

Validation services are READ-ONLY. The approve/unapprove endpoints
have been removed — Mark Ready in the run status bar performs
validation in real time and refuses with an error message if any
errors are present.
"""

from fastapi import APIRouter, Depends, Request
from starlette.responses import HTMLResponse, Response

from ..context import AppContext
from ..models.validation import ColorBalanceStatus
from ..services import index_collision_validator
from ..services.validation import ValidationService
from ..templating import render, templates
from .dependencies import get_ctx


router = APIRouter(tags=["validation"])


def _validate_run(run, ctx):
    return ValidationService.validate_run(
        run,
        test_profile_repo=ctx.test_profile_repo,
        app_profile_repo=ctx.app_profile_repo,
        instrument_config=ctx.instrument_config,
    )


# ---------------------------------------------------------------------------
# Per-cell data builders for Jinja2 templates
# ---------------------------------------------------------------------------

# The three views of a lane's heatmap: the name a request gives, the matrix
# field it draws, and its button's label.
_HEATMAP_KINDS = {"i7": "i7_distances", "i5": "i5_distances", "combined": "combined_distances"}
_HEATMAP_KIND_LABELS = [("i7", "i7"), ("i5", "i5"), ("combined", "i7+i5")]


def _heatmap_lanes(result):
    """Each lane with a heatmap and its number of samples, for the buttons."""
    return [{"lane": lane, "count": len(matrix.sample_names)}
            for lane, matrix in sorted(result.distance_matrices.items())
            if len(matrix.sample_names) >= 2]


def _heatmap_lane(matrix, lane, kind):
    """One lane's table of one kind, for _heatmap_view.html."""
    n = len(matrix.sample_names)
    names = [name[:8] + ".." if len(name) > 8 else name for name in matrix.sample_names]
    full_names = list(matrix.sample_names)
    distances = getattr(matrix, _HEATMAP_KINDS[kind])
    rows = []
    for i in range(n):
        row = []
        for j in range(n):
            dist = distances[i][j]
            if i == j:
                row.append({"content": "-", "class": "heatmap-cell diagonal", "title": f"{full_names[i]} (self)"})
            elif dist is None:
                row.append({"content": "N/A", "class": "heatmap-cell no-data", "title": f"{full_names[i]} × {full_names[j]}: no distance data"})
            else:
                dist_class = min(dist, 10)
                row.append({
                    "content": str(dist),
                    "class": f"heatmap-cell dist-{dist_class}",
                    "title": f"{full_names[i]} × {full_names[j]}: distance {dist}",
                })
        rows.append(row)
    return {"lane": lane, "names": names, "full_names": full_names, "cells": rows}


def _channel_class(percent: float) -> str:
    """CSS class for a channel percentage value."""
    if percent >= 50:
        return "channel-high"
    elif percent >= 25:
        return "channel-medium"
    elif percent > 0:
        return "channel-low"
    return "channel-zero"


def _build_color_balance_ctx(result):
    """Build context dict for _color_balance_tab.html."""
    if not result.color_balance_enabled:
        return {
            "color_balance_enabled": False,
            "color_balance_desc": None,
            "legend": None,
            "lanes": [],
        }

    if not result.color_balance:
        return {
            "color_balance_enabled": True,
            "color_balance_desc": None,
            "legend": None,
            "lanes": [],
        }

    cc = result.channel_config
    if cc:
        ch1_name = cc["channel1_name"]
        ch1_bases = ", ".join(cc["channel1_bases"])
        ch2_name = cc["channel2_name"]
        ch2_bases = ", ".join(cc["channel2_bases"])
        dark = cc.get("dark_base", "G")
        desc_text = (
            f"This instrument uses {ch1_name} ({ch1_bases}) and {ch2_name} ({ch2_bases}) channels. "
            f"{dark} bases are dark (neither channel). Good color balance requires signals "
            f"in both channels at each position."
        )
        legend = {
            "ch1_name": ch1_name,
            "ch1_bases": "+".join(cc["channel1_bases"]),
            "ch2_name": ch2_name,
            "ch2_bases": "+".join(cc["channel2_bases"]),
        }
    else:
        desc_text = (
            "2-color chemistry requires signals in both channels at each position. "
            "Good color balance ensures accurate base calling."
        )
        legend = {
            "ch1_name": "Channel 1",
            "ch1_bases": "A+C",
            "ch2_name": "Channel 2",
            "ch2_bases": "C+T",
        }

    lanes = []
    for lane in sorted(result.color_balance.keys()):
        lb = result.color_balance[lane]
        tables = []

        for index_balance in [lb.i7_balance, lb.i5_balance]:
            if not index_balance or not index_balance.positions:
                continue
            first_pos = index_balance.positions[0]
            rows = []
            for pos in index_balance.positions:
                status_cls = f"status-{pos.status.value}"
                if pos.status == ColorBalanceStatus.OK:
                    status_icon = "✓"
                elif pos.status == ColorBalanceStatus.WARNING:
                    status_icon = "⚠"
                else:
                    status_icon = "✗"
                rows.append({
                    "position": pos.position,
                    "a_count": pos.a_count,
                    "c_count": pos.c_count,
                    "g_count": pos.g_count,
                    "t_count": pos.t_count,
                    "channel1_pct": f"{pos.channel1_percent:.0f}%",
                    "channel1_class": _channel_class(pos.channel1_percent),
                    "channel2_pct": f"{pos.channel2_percent:.0f}%",
                    "channel2_class": _channel_class(pos.channel2_percent),
                    "status_icon": status_icon,
                    "status_cls": status_cls,
                    "row_cls": f"cb-row {status_cls}",
                })
            tables.append({
                "index_type": index_balance.index_type,
                "ch1_name": first_pos.channel1_name,
                "ch2_name": first_pos.channel2_name,
                "rows": rows,
            })

        lanes.append({
            "lane": lb.lane,
            "sample_count": lb.sample_count,
            "has_issues": lb.has_issues,
            "tables": tables,
        })

    return {
        "color_balance_enabled": True,
        "color_balance_desc": desc_text,
        "legend": legend,
        "lanes": lanes,
    }


def _build_dark_cycles_ctx(result):
    """Build context dict for _dark_cycles_tab.html."""
    if not result.color_balance_enabled:
        return {
            "color_balance_enabled": False,
            "desc_text": None,
            "summary": [],
            "dark_base": None,
            "legend_dark_base": None,
            "rows": [],
        }

    samples = result.dark_cycle_samples
    if not samples:
        return {
            "color_balance_enabled": True,
            "desc_text": None,
            "summary": [],
            "dark_base": None,
            "legend_dark_base": None,
            "rows": [],
        }

    dark_base = samples[0].dark_base
    cc = result.channel_config
    if cc:
        desc_text = (
            f"Dark base for this chemistry: {dark_base} (no signal in either channel). "
            f"Two consecutive dark bases at the start of an index prevent reliable detection "
            f"of the index read start. One dark base in the first two positions is acceptable."
        )
    else:
        desc_text = (
            f"Dark base: {dark_base}. Two consecutive dark bases at the start of an index "
            f"prevent reliable detection of the index read start."
        )

    error_count = sum(1 for s in samples if s.i7_leading_dark >= 2 or s.i5_leading_dark >= 2)
    warning_count = sum(
        1 for s in samples
        if (s.i7_leading_dark == 1 or s.i5_leading_dark == 1)
        and s.i7_leading_dark < 2 and s.i5_leading_dark < 2
    )

    summary = []
    if error_count > 0:
        summary.append({"text": f"{error_count} error(s)", "cls": "dc-summary-error"})
    if warning_count > 0:
        summary.append({"text": f"{warning_count} warning(s)", "cls": "dc-summary-warning"})
    if not summary:
        summary.append({"text": "No dark cycle issues", "cls": "dc-summary-ok"})

    def _viz(sequence):
        if not sequence:
            return None
        bases = []
        for i, base in enumerate(sequence):
            is_dark = base.upper() == dark_base.upper()
            is_leading = i < 2
            cls_parts = ["dc-base"]
            if is_dark:
                cls_parts.append("dc-dark")
            if is_leading:
                cls_parts.append("dc-leading")
            if is_dark and is_leading:
                cls_parts.append("dc-dark-leading")
            bases.append({"base": base.upper(), "cls": " ".join(cls_parts)})
        return bases

    def _status(leading_dark):
        if leading_dark >= 2:
            return "Error — two dark", "dc-status-error"
        elif leading_dark == 1:
            return "OK — one dark", "dc-status-warning"
        return "OK", "dc-status-ok"

    rows = []
    for sample in samples:
        has_error = sample.i7_leading_dark >= 2 or sample.i5_leading_dark >= 2
        has_warning = (
            not has_error
            and (sample.i7_leading_dark == 1 or sample.i5_leading_dark == 1)
        )
        row_cls = "dc-row"
        if has_error:
            row_cls += " dc-row-error"
        elif has_warning:
            row_cls += " dc-row-warning"

        i7_viz = _viz(sample.i7_sequence) if sample.i7_sequence else None
        i7_status_text, i7_status_cls = _status(sample.i7_leading_dark) if sample.i7_sequence else (None, None)

        i5_viz = _viz(sample.i5_read_sequence) if sample.i5_sequence else None
        i5_status_text, i5_status_cls = _status(sample.i5_leading_dark) if sample.i5_sequence else (None, None)

        rows.append({
            "sample_name": sample.sample_name,
            "row_cls": row_cls,
            "i7_viz": i7_viz,
            "i7_status_text": i7_status_text,
            "i7_status_cls": i7_status_cls,
            "i5_viz": i5_viz,
            "i5_status_text": i5_status_text,
            "i5_status_cls": i5_status_cls,
        })

    return {
        "color_balance_enabled": True,
        "desc_text": desc_text,
        "summary": summary,
        "dark_base": dark_base,
        "legend_dark_base": dark_base,
        "rows": rows,
    }


def _render_tab_contents(run_id, result, lanes_not_drawn=None):
    """Pre-render each tab's body to an HTML string for Jinja2 |safe interpolation.

    ``lanes_not_drawn``: lane -> indexed samples, for each lane too large for
    a heatmap (``lanes_too_large_to_draw``), which the Heatmaps tab names."""
    env = templates.env
    # Colour balance on, but no dye channels: the checks did not run
    # (color_balance_without_channels), so "no indexed samples" would be the
    # wrong reason (review leftover O5).
    no_channels = result.color_balance_enabled and not result.channel_config
    return {
        "issues_html": env.get_template("validation/_issues_tab.html").render(result=result),
        "heatmaps_html": env.get_template("validation/_heatmaps_tab.html").render(
            run_id=run_id,
            lanes=_heatmap_lanes(result),
            lanes_not_drawn=lanes_not_drawn or {},
            heatmap_cap=index_collision_validator.MAX_HEATMAP_SAMPLES,
        ),
        "color_balance_html": env.get_template("validation/_color_balance_tab.html").render(
            **_build_color_balance_ctx(result), no_channels=no_channels,
        ),
        "dark_cycles_html": env.get_template("validation/_dark_cycles_tab.html").render(
            **_build_dark_cycles_ctx(result), no_channels=no_channels,
        ),
    }


@router.get("/runs/{run_id}/validation/heatmap", response_class=HTMLResponse)
def validation_heatmap(
    request: Request,
    run_id: str,
    lane: int = 0,
    kind: str = "i7",
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """GET /runs/{run_id}/validation/heatmap?lane=&kind= — one lane's
    index-distance table of one kind (i7, i5 or combined), with a button for
    each other lane and kind. Read-only. The Heatmaps tab asks for it when it
    is first shown, so the page holds no table: every lane's three tables made
    a 96-sample, eight-lane page 30.9 MB (outside review 2026-11-06,
    finding 2). The collision checks do not depend on it."""
    run = ctx.run_repo.get_by_id(run_id)
    if not run:
        return Response("Run not found", status_code=404)
    if kind not in _HEATMAP_KINDS:
        return Response("Unknown heatmap kind. Reload the page.", status_code=400)
    result = _validate_run(run, ctx)
    lanes = _heatmap_lanes(result)
    if lane not in [entry["lane"] for entry in lanes]:
        return Response(f"Lane {lane} has no heatmap. Reload the page.", status_code=404)
    return render(request, "validation/_heatmap_view.html", {
        "run_id": run.id,
        "lanes": lanes,
        "kind": kind,
        "kinds": _HEATMAP_KIND_LABELS,
        "lane": _heatmap_lane(result.distance_matrices[lane], lane, kind),
    })


@router.get("/runs/{run_id}/validation", response_class=HTMLResponse)
def validation_page(
    request: Request,
    run_id: str,
    ctx: AppContext = Depends(get_ctx),
) -> Response:
    """GET /runs/{run_id}/validation — full page with all tabs pre-rendered."""
    run = ctx.run_repo.get_by_id(run_id)
    if not run:
        return Response("Run not found", status_code=404)

    result = _validate_run(run, ctx)
    error_count = result.error_count
    warning_count = result.warning_count
    issue_count = error_count + warning_count
    has_matrices = bool(result.distance_matrices)
    # A lane over the drawing cap has no heatmap, though its collisions were
    # checked: say so rather than "no lanes with multiple indexed samples"
    # (outside review 2026-11-06, finding 6).
    lanes_not_drawn = index_collision_validator.IndexCollisionValidator.lanes_too_large_to_draw(
        run, ctx.instrument_config)
    color_balance_enabled = result.color_balance_enabled
    color_balance_issues = result.color_balance_issue_count
    dark_cycle_count = len(result.dark_cycle_errors)

    ctx_dict = {
        "run": run,
        "run_id": run_id,
        "result": result,
        "issue_count": issue_count,
        "color_balance_enabled": color_balance_enabled,
        "color_balance_issues": color_balance_issues,
        "dark_cycle_count": dark_cycle_count,
        "has_matrices": has_matrices,
        "lanes_not_drawn": lanes_not_drawn,
        "has_color_balance": bool(result.color_balance),
        # The tab's body says why the checks did not run; its button must open.
        "color_balance_no_channels": color_balance_enabled and not result.channel_config,
        "can_mark_ready": result.error_count == 0,
        **_render_tab_contents(run_id, result, lanes_not_drawn),
    }
    return render(request, "validation/page.html", ctx_dict)
