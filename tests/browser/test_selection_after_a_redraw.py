"""The selection a drag or a key carries is the chips the page shows
selected (review 2026-10-28, finding A1).

Chips selected while a multi-drop's answer is on its way lose their
highlight when the answer redraws the page, but app.js kept them in its
selection. A chip of it dragged on its own then carried them all, so the
row aimed at got the selection's first index and the rows below it the
rest -- with no question, since those rows were empty, and no check can see
it: every index is still unique. Enter on a row did the same with the
first of them.
"""

from datetime import datetime

import pytest
from playwright.sync_api import expect

from seqsetup.models.index import Index, IndexKit, IndexMode, IndexPair, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, RunStatus, SequencingRun
from .conftest import hold_edit_lock

RUN_ID = "selection-after-redraw"
KIT = "Selection-Redraw-Kit"


def _sequence(prefix, k):
    bases = ""
    for _ in range(6):
        bases += "ACGT"[k % 4]
        k //= 4
    return prefix + bases


I7 = [_sequence("AC", k) for k in range(20)]
I5 = [_sequence("GT", k) for k in range(20)]


@pytest.fixture
def kit(app_ctx):
    from seqsetup.services.validation import clear_validation_cache
    kit = IndexKit(
        name=KIT, version="1.0", index_mode=IndexMode.UNIQUE_DUAL,
        index_pairs=[
            IndexPair(id=f"{KIT}_P{k:02d}", name=f"P{k:02d}",
                      index1=Index(name=f"P{k:02d}", sequence=I7[k], index_type=IndexType.I7),
                      index2=Index(name=f"P{k:02d}", sequence=I5[k], index_type=IndexType.I5))
            for k in range(20)
        ],
    )
    app_ctx.index_kit_repo.save(kit)
    clear_validation_cache()
    yield kit
    app_ctx.index_kit_repo.delete(kit.name, kit.version)
    clear_validation_cache()


@pytest.fixture
def run_id(app_ctx, kit):
    t = datetime(2026, 1, 10, 9, 0, 0)
    run = SequencingRun(
        id=RUN_ID, run_name="Selection after a redraw",
        instrument_platform=InstrumentPlatform.NOVASEQ_X, flowcell_type="10B",
        run_cycles=RunCycles(151, 151, 8, 8), status=RunStatus.DRAFT,
        created_at=t, updated_at=t,
    )
    for n in range(1, 13):
        run.add_sample(Sample(id=f"{RUN_ID}-s{n}", sample_id=f"SR-{n:02d}", lanes=[1]))
    app_ctx.run_repo.save(run)
    hold_edit_lock(app_ctx, RUN_ID)
    yield RUN_ID
    app_ctx.run_repo.collection.delete_one({"_id": RUN_ID})


def _open(page, base_url):
    page.set_viewport_size({"width": 1600, "height": 1800})
    page.goto(f"{base_url}/runs/{RUN_ID}")
    page.wait_for_load_state("networkidle")
    with page.expect_response(lambda r: "/indexes/kit-content" in r.url and r.status == 200):
        page.select_option("#index-kit-dropdown", f"{KIT}:1.0")
    _settled(page)


def _settled(page):
    page.wait_for_function(
        "() => !document.querySelector('.htmx-request, .htmx-swapping, .htmx-settling, .htmx-added')")


def _zone(page, n):
    return page.locator(f"#sample-row-{RUN_ID}-s{n} .drop-zone.i7-drop")


def _chip(page, k):
    return page.locator(f'#index-list-container [data-index-pair-id="{KIT}_P{k:02d}"]')


def _stored_i7(app_ctx, n):
    run = app_ctx.run_repo.get_by_id(RUN_ID)
    return next(s for s in run.samples if s.id == f"{RUN_ID}-s{n}").index1_sequence


def _select_while_a_redraw_is_on_its_way(page):
    """P00-P02 dropped on rows 1-3; while that answer is held, P05-P07 are
    selected; then the answer lands and redraws the page."""
    held = []
    page.route("**/samples/assign-indexes-bulk", lambda route: held.append((route, route.fetch())))
    _chip(page, 0).click()
    _chip(page, 2).click(modifiers=["Shift"])
    _chip(page, 0).drag_to(_zone(page, 1))
    for _ in range(200):
        if held:
            break
        page.wait_for_timeout(25)
    assert held, "the multi-drop was never sent"

    _chip(page, 5).click()
    _chip(page, 7).click(modifiers=["Shift"])
    expect(page.locator(".index-selected")).to_have_count(3)

    route, answer = held[0]
    route.fulfill(response=answer)
    page.unroute("**/samples/assign-indexes-bulk")
    _settled(page)
    page.wait_for_timeout(300)


@pytest.mark.browser
def test_a_chip_dragged_alone_after_a_redraw_gives_only_itself(
        logged_in_page, base_url, app_ctx, run_id):
    page = logged_in_page
    _open(page, base_url)
    _select_while_a_redraw_is_on_its_way(page)
    expect(page.locator(".index-selected")).to_have_count(0)

    with page.expect_response(lambda r: "assign-index" in r.url):
        _chip(page, 6).drag_to(_zone(page, 6))
    _settled(page)

    assert _stored_i7(app_ctx, 6) == I7[6], "row 6 was aimed at with P06"
    assert _stored_i7(app_ctx, 7) is None and _stored_i7(app_ctx, 8) is None, (
        "the rows below the one aimed at were given indexes nobody dropped on them")


@pytest.mark.browser
def test_enter_on_a_row_after_a_redraw_gives_nothing_unseen(
        logged_in_page, base_url, app_ctx, run_id):
    page = logged_in_page
    _open(page, base_url)
    _select_while_a_redraw_is_on_its_way(page)
    sent = []
    page.on("request", lambda r: sent.append(r.url) if "assign-index" in r.url else None)

    _zone(page, 6).focus()
    page.keyboard.press("Enter")
    page.wait_for_timeout(500)
    _settled(page)

    assert sent == [], sent
    assert _stored_i7(app_ctx, 6) is None


@pytest.mark.browser
def test_control_a_selection_made_after_the_redraw_still_drags_together(
        logged_in_page, base_url, app_ctx, run_id):
    page = logged_in_page
    _open(page, base_url)
    _select_while_a_redraw_is_on_its_way(page)

    _chip(page, 5).click()
    _chip(page, 7).click(modifiers=["Shift"])
    expect(page.locator(".index-selected")).to_have_count(3)
    with page.expect_response(lambda r: "assign-indexes-bulk" in r.url):
        _chip(page, 6).drag_to(_zone(page, 6))
    _settled(page)

    assert [_stored_i7(app_ctx, n) for n in (6, 7, 8)] == I7[5:8]


@pytest.mark.browser
def test_a_shift_click_after_a_redraw_starts_from_nothing_unseen(
        logged_in_page, base_url, app_ctx, run_id):
    """A Shift-click selects from the last chip selected: after the redraw
    that is none the page shows, so it selects the chip clicked, not a run
    from P07 that nothing on the page marks."""
    page = logged_in_page
    _open(page, base_url)
    _select_while_a_redraw_is_on_its_way(page)

    _chip(page, 9).click(modifiers=["Shift"])

    expect(page.locator(".index-selected")).to_have_count(1)
    assert page.evaluate("selectedIndexes.map(i => i.id)") == [f"{KIT}_P09"]
