"""After Back, the run page's kit dropdown names the kit whose chips it shows
(review 2026-10-28, editing-browser).

The row boxes and tick boxes carry autocomplete="off" so that Back shows what
is stored (review EDITING-3); the kit dropdown did not. Two versions of one
kit hold the same chip names and ids: after Back the dropdown read v2 while
the server had drawn v1's chips, and a chip dragged gave v1's sequences --
the row shows only the kit's name, which both versions share. The dropdown
now carries autocomplete="off" too.
"""

from datetime import datetime

import pytest

from seqsetup.models.index import Index, IndexKit, IndexMode, IndexPair, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, RunStatus, SequencingRun
from .conftest import hold_edit_lock

RUN_ID = "review-back-kit"
KIT = "AAA-Review-Versions-Kit"     # sorts first, so v1 is the page's default kit
V1 = ["ACGTACGT", "TGCATGCA"]
V2 = ["CCGGTTAA", "GGAACCTT"]


def _kit(version, seqs):
    return IndexKit(
        name=KIT, version=version, index_mode=IndexMode.UNIQUE_DUAL,
        index_pairs=[IndexPair(
            id=f"{KIT}_UDP{k + 1:04d}", name=f"UDP{k + 1:04d}",
            index1=Index(name=f"UDP{k + 1:04d}", sequence=s, index_type=IndexType.I7),
            index2=Index(name=f"UDP{k + 1:04d}", sequence=s[::-1], index_type=IndexType.I5))
            for k, s in enumerate(seqs)])


@pytest.fixture
def run_id(app_ctx):
    from seqsetup.services.validation import clear_validation_cache
    kits = [_kit("1.0.0", V1), _kit("2.0.0", V2)]
    # v1 first in the kit list, so it is the kit the page draws by default
    # (index_kits[0]); the shared screenshot kit goes back after them.
    from .conftest import SCREENSHOT_KIT_NAME
    shot = app_ctx.index_kit_repo.get_by_name_and_version(SCREENSHOT_KIT_NAME, "1.0")
    app_ctx.index_kit_repo.delete(SCREENSHOT_KIT_NAME, "1.0")
    for kit in kits:
        app_ctx.index_kit_repo.save(kit)
    app_ctx.index_kit_repo.save(shot)
    clear_validation_cache()
    t = datetime(2026, 1, 10, 9, 0, 0)
    run = SequencingRun(
        id=RUN_ID, run_name="Review back kit",
        instrument_platform=InstrumentPlatform.NOVASEQ_X, flowcell_type="10B",
        run_cycles=RunCycles(151, 151, 8, 8), status=RunStatus.DRAFT,
        created_at=t, updated_at=t)
    for n in (1, 2):
        run.add_sample(Sample(id=f"{RUN_ID}-s{n}", sample_id=f"BK-0{n}", lanes=[1]))
    app_ctx.run_repo.save(run)
    hold_edit_lock(app_ctx, RUN_ID)
    yield RUN_ID
    app_ctx.run_repo.collection.delete_one({"_id": RUN_ID})
    for kit in kits:
        app_ctx.index_kit_repo.delete(kit.name, kit.version)
    clear_validation_cache()


def _chip_kits(page):
    return page.evaluate(
        "[...new Set([...document.querySelectorAll('#index-list-container [data-kit-id]')]"
        ".map(c => c.dataset.kitId))]")


@pytest.mark.browser
def test_after_back_the_kit_dropdown_names_the_kit_whose_chips_are_shown(
        logged_in_page, base_url, app_ctx, run_id):
    page = logged_in_page
    page.set_viewport_size({"width": 1600, "height": 1400})
    resp = page.goto(f"{base_url}/runs/{RUN_ID}")
    page.wait_for_load_state("networkidle")
    first = page.locator("#index-kit-dropdown").input_value()
    with page.expect_response(lambda r: "/indexes/kit-content" in r.url):
        page.select_option("#index-kit-dropdown", f"{KIT}:2.0.0")
    page.wait_for_timeout(300)

    page.click("a.validate-details-link")
    page.wait_for_load_state("networkidle")
    page.go_back()
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(500)

    shown = page.locator("#index-kit-dropdown").input_value()
    chips = _chip_kits(page)

    # What a drag of UDP0001 onto the first sample now gives.
    with page.expect_response(lambda r: "/assign-index" in r.url) as answer:
        page.locator('#index-list-container [data-index-pair-id$="_UDP0001"]').drag_to(
            page.locator(f"#sample-row-{RUN_ID}-s1 .drop-zone.i7-drop"))
    stored = app_ctx.run_repo.get_by_id(RUN_ID).samples[0]

    assert chips == [shown], f"the dropdown reads {shown} over chips of {chips}"


@pytest.mark.browser
@pytest.mark.parametrize("how", ["reload", "pageshow-persisted"])
def test_after_a_reload_the_kit_dropdown_names_the_kit_whose_chips_are_shown(
        logged_in_page, base_url, app_ctx, run_id, how):
    page = logged_in_page
    page.goto(f"{base_url}/runs/{RUN_ID}")
    page.wait_for_load_state("networkidle")
    with page.expect_response(lambda r: "/indexes/kit-content" in r.url):
        page.select_option("#index-kit-dropdown", f"{KIT}:2.0.0")
    page.wait_for_timeout(300)
    if how == "reload":
        page.reload()
    else:
        with page.expect_navigation():
            page.evaluate("window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}))")
    page.wait_for_load_state("networkidle")
    shown = page.locator("#index-kit-dropdown").input_value()
    chips = _chip_kits(page)
    assert chips == [shown]
