"""The Heatmaps tab loads one lane's table when it is opened, and its buttons
swap in another kind or lane (outside review 2026-11-06, finding 2)."""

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
