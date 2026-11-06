"""The Heatmaps tab loads one lane's table when it is opened, and its buttons
swap in another kind or lane (outside review 2026-11-06, finding 2)."""

import re

import pytest
from playwright.sync_api import expect

from seqsetup.models.index import Index, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, SequencingRun

RUN = "browser-heatmap-lanes"


@pytest.fixture
def two_lane_run(app_ctx):
    run = SequencingRun(id=RUN, run_name="Two lanes", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B")
    for sid, i7, i5, lane in (("A1", "AAAAAAAA", "CCCCCCCC", 1), ("A2", "GGGGGGGG", "TTTTTTTT", 1),
                              ("B1", "ACACACAC", "CCCCCCCC", 2), ("B2", "ACACACAT", "GGGGGGGG", 2),
                              ("B3", "TTTTAAAA", "ACGTACGT", 2)):
        sample = Sample(sample_id=sid, lanes=[lane])
        sample.assign_index1(Index(name=f"{sid}-i7", sequence=i7, index_type=IndexType.I7))
        sample.assign_index2(Index(name=f"{sid}-i5", sequence=i5, index_type=IndexType.I5))
        run.add_sample(sample)
    app_ctx.run_repo.save(run)
    yield RUN
    app_ctx.run_repo.collection.delete_one({"_id": RUN})


def _swap(page, label):
    with page.expect_response(lambda r: "/validation/heatmap?" in r.url and r.status == 200):
        page.locator("#heatmap-view").get_by_role("button", name=label, exact=True).click()


@pytest.mark.browser
def test_the_tab_loads_its_table_when_opened(logged_in_page, base_url, two_lane_run):
    page = logged_in_page
    asked = []
    page.on("request", lambda r: asked.append(r.url) if "/validation/heatmap?" in r.url else None)
    page.goto(f"{base_url}/runs/{two_lane_run}/validation")
    page.wait_for_load_state("networkidle")
    assert asked == []

    page.get_by_role("button", name="Heatmaps").click()

    table = page.locator("#heatmap-view .heatmap-table")
    expect(table).to_have_count(1)
    expect(page.locator("#heatmap-view .lane-header")).to_have_text("Lane 1")
    expect(table.locator(".heatmap-header")).to_have_count(2)
    expect(page.get_by_role("button", name="i7", exact=True)).to_have_attribute("aria-pressed", "true")
    assert len(asked) == 1


@pytest.mark.browser
def test_the_buttons_swap_in_another_kind_and_lane(logged_in_page, base_url, two_lane_run):
    page = logged_in_page
    page.goto(f"{base_url}/runs/{two_lane_run}/validation")
    page.get_by_role("button", name="Heatmaps").click()
    expect(page.locator("#heatmap-view .heatmap-table")).to_have_count(1)

    _swap(page, "Lane 2 (3 samples)")
    _swap(page, "i5")

    expect(page.locator("#heatmap-view .lane-header")).to_have_text("Lane 2")
    expect(page.locator("#heatmap-view .heatmap-table")).to_have_count(1)
    expect(page.locator("#heatmap-view td[title='B1 × B2: distance 8']")).to_have_count(1)
    expect(page.get_by_role("button", name="i5", exact=True)).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_role("button", name="Lane 2 (3 samples)", exact=True)).to_have_attribute(
        "aria-pressed", "true")


HEATMAP_URL = re.compile(r"/validation/heatmap\?")


def _opened(page, base_url, run_id):
    page.goto(f"{base_url}/runs/{run_id}/validation")
    page.wait_for_load_state("networkidle")
    page.get_by_role("button", name="Heatmaps").click()


@pytest.mark.browser
def test_the_last_button_clicked_wins(logged_in_page, base_url, two_lane_run):
    """Outside review of a1bc4f6, finding 2: i5 then i7+i5 clicked while
    both were on their way, i5 answered first and replaced the view, and the
    i7+i5 answer landed on the view it had removed: the screen stayed on i5."""
    page = logged_in_page
    _opened(page, base_url, two_lane_run)
    expect(page.locator("#heatmap-view .heatmap-table")).to_have_count(1)

    held = []
    page.route(HEATMAP_URL, lambda route: held.append(route))
    try:
        page.locator("#heatmap-view").get_by_role("button", name="i5", exact=True).click()
        for _ in range(100):
            if held:
                break
            page.wait_for_timeout(50)
        page.locator("#heatmap-view").get_by_role("button", name="i7+i5", exact=True).click()
        for _ in range(100):
            if len(held) == 2:
                break
            page.wait_for_timeout(50)
        assert [r.request.url.rsplit("kind=", 1)[1] for r in held] == ["i5", "combined"]
        try:
            held[0].continue_()
        except Exception:
            pass  # the i7+i5 click called it off
        page.wait_for_timeout(300)
        held[1].continue_()
    finally:
        page.unroute(HEATMAP_URL)

    expect(page.get_by_role("button", name="i7+i5", exact=True)).to_have_attribute("aria-pressed", "true")
    expect(page.locator("#heatmap-view td[title='A1 × A2: distance 16']")).to_have_count(1)


def _first_load_fails(page, base_url, run_id):
    failed = []

    def fail(route):
        failed.append(route.request.url)
        route.abort()

    page.route(HEATMAP_URL, fail)
    try:
        _opened(page, base_url, run_id)
        for _ in range(100):
            if failed:
                break
            page.wait_for_timeout(50)
        assert failed, "the heatmap was not asked for"
        page.wait_for_timeout(200)
    finally:
        page.unroute(HEATMAP_URL)


@pytest.mark.browser
def test_a_failed_first_load_says_so_and_can_be_tried_again(logged_in_page, base_url, two_lane_run):
    """Outside review of a1bc4f6, finding 3: the first load failed, and the
    tab said "Loading the heatmap…" for good, with no way to ask again."""
    page = logged_in_page
    _first_load_fails(page, base_url, two_lane_run)

    expect(page.locator("#heatmap-view")).to_contain_text("The heatmap did not load.")
    expect(page.get_by_text("Loading the heatmap…")).to_be_hidden()
    page.locator("#heatmap-view").get_by_role("button", name="Try again").click()

    expect(page.locator("#heatmap-view .heatmap-table")).to_have_count(1)
    expect(page.locator("#heatmap-view .lane-header")).to_have_text("Lane 1")


@pytest.mark.browser
def test_a_failed_first_load_is_asked_again_when_the_tab_is_opened_again(
        logged_in_page, base_url, two_lane_run):
    page = logged_in_page
    _first_load_fails(page, base_url, two_lane_run)

    page.get_by_role("button", name="Issues").click()
    page.get_by_role("button", name="Heatmaps").click()

    expect(page.locator("#heatmap-view .heatmap-table")).to_have_count(1)
