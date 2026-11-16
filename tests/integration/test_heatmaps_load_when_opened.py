"""The Check page's Heatmaps load one lane and one kind at a time, when opened.

Every tab was built into the page, and the Heatmaps tab held three tables
(i7, i5, combined) for every lane: 96 samples on all eight lanes of a 10B
made a 30.9 MB page of 24 tables, though the page opens on Issues and shows
at most one table (outside review 2026-11-06, finding 2). The tab now holds
an empty view that asks for one lane's table of one kind when it is first
shown (GET /runs/{id}/validation/heatmap, read-only), and each lane and
kind button asks for its own. The collision checks do not depend on any of
it. This brings back a heatmap fragment the Jinja port (d9a2311) had removed
when every tab was built into the page.
"""

import re

import pytest

from seqsetup.models.index import Index, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunStatus, SequencingRun

RUN = "heatmap-lazy-run"


def _seq(n, length=8):
    out = ""
    for _ in range(length):
        out += "ACGT"[n % 4]
        n //= 4
    return out


def _sample(sample_id, i7, i5, lanes):
    sample = Sample(sample_id=sample_id, lanes=lanes)
    sample.assign_index1(Index(name=f"{sample_id}-i7", sequence=i7, index_type=IndexType.I7))
    sample.assign_index2(Index(name=f"{sample_id}-i5", sequence=i5, index_type=IndexType.I5))
    return sample


def _save(ctx, samples, status=RunStatus.DRAFT):
    run = SequencingRun(id=RUN, run_name="Lazy", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B", status=status)
    for sample in samples:
        run.add_sample(sample)
    ctx.run_repo.save(run)


def _three_lanes(ctx, **run):
    """Lane 2's two samples are 1 apart on i7 and 8 apart on i5."""
    _save(ctx, [
        _sample("A1", "AAAAAAAA", "CCCCCCCC", [1]),
        _sample("A2", "GGGGGGGG", "TTTTTTTT", [1]),
        _sample("B1", "ACACACAC", "CCCCCCCC", [2]),
        _sample("B2", "ACACACAT", "GGGGGGGG", [2]),
        _sample("C1", "TTTTAAAA", "ACGTACGT", [3]),
        _sample("C2", "AAAATTTT", "TGCATGCA", [3]),
        _sample("C3", "CCCCGGGG", "GTCAGTCA", [3]),
    ], **run)


def _view(client, lane, kind):
    return client.get(f"/runs/{RUN}/validation/heatmap", params={"lane": lane, "kind": kind})


class TestThePageHoldsNoHeatmap:

    def test_the_tab_asks_for_the_first_lane_when_shown(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _three_lanes(ctx)

        page = logged_in_client.get(f"/runs/{RUN}/validation").text

        assert 'class="heatmap-table"' not in page
        (view,) = re.findall(r'<div id="heatmap-view"[^>]*>', page)
        assert f'hx-get="/runs/{RUN}/validation/heatmap?lane=1&amp;kind=i7"' in view
        # Asked again each time it is shown, and on Try again, until it loads
        # (outside review of a1bc4f6, finding 3).
        assert 'hx-trigger="intersect, retry"' in view
        assert 'hx-sync="#heatmaps-tab:replace"' in view
        assert len(re.findall(r'<div class="heatmaps-tab-content" id="heatmaps-tab">', page)) == 1

    def test_96_samples_on_eight_lanes_make_a_small_page(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _save(ctx, [_sample(f"SAMPLE-{i:04d}", _seq(i * 37 + 5), _seq(i * 53 + 11), [])
                    for i in range(96)])

        page = logged_in_client.get(f"/runs/{RUN}/validation")
        one = _view(logged_in_client, 8, "combined")

        assert page.status_code == one.status_code == 200
        assert len(page.content) < 1_000_000, len(page.content)
        assert len(one.content) < 1_500_000, len(one.content)
        assert one.text.count('class="heatmap-table"') == 1
        assert one.text.count('class="heatmap-header"') == 96


class TestOneLaneOfOneKind:

    @pytest.mark.parametrize("kind, distance", [("i7", 1), ("i5", 8), ("combined", 9)])
    def test_the_kind_asked_for(self, logged_in_client, fresh_app, kind, distance):
        _app, ctx, _db = fresh_app
        _three_lanes(ctx)

        resp = _view(logged_in_client, 2, kind)

        assert resp.status_code == 200
        assert resp.text.count('class="heatmap-table"') == 1
        assert "Lane 2" in resp.text
        assert f"B1 × B2: distance {distance}" in resp.text
        assert "A1" not in resp.text and "C1" not in resp.text

    def test_the_buttons_ask_for_their_own_view(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _three_lanes(ctx)

        html = _view(logged_in_client, 2, "i5").text
        buttons = re.findall(r"<button[^>]*>.*?</button>", html, re.S)

        def button(label):
            (found,) = [b for b in buttons if b.endswith(f">{label}</button>")]
            get = re.search(r'hx-get="([^"]+)"', found).group(1)
            return get, re.search(r'aria-pressed="(\w+)"', found).group(1)

        base = f"/runs/{RUN}/validation/heatmap?"
        assert [button(label) for label in ("i7", "i5", "i7+i5")] == [
            (f"{base}lane=2&amp;kind=i7", "false"),
            (f"{base}lane=2&amp;kind=i5", "true"),
            (f"{base}lane=2&amp;kind=combined", "false")]
        assert [button(f"Lane {n} ({count} samples)") for n, count in ((1, 2), (2, 2), (3, 3))] == [
            (f"{base}lane=1&amp;kind=i5", "false"),
            (f"{base}lane=2&amp;kind=i5", "true"),
            (f"{base}lane=3&amp;kind=i5", "false")]
        assert len(buttons) == 6
        assert all('hx-target="#heatmap-view"' in b for b in buttons)
        # Every ask goes through the tab, which no answer replaces: the last
        # click calls off the one before it (outside review of a1bc4f6,
        # finding 2).
        assert all('hx-sync="#heatmaps-tab:replace"' in b for b in buttons)

    def test_one_lane_shows_no_lane_buttons(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _save(ctx, [_sample("A1", "AAAAAAAA", "CCCCCCCC", [1]),
                    _sample("A2", "GGGGGGGG", "TTTTTTTT", [1])])

        html = _view(logged_in_client, 1, "i7").text

        assert "lane=1&amp;kind=i5" in html
        assert ">Lane 1 (2 samples)</button>" not in html

    def test_a_ready_run_has_its_heatmaps_too(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _three_lanes(ctx, status=RunStatus.READY)

        assert _view(logged_in_client, 3, "i7").status_code == 200


class TestWhatItRefuses:

    def test_a_kind_it_does_not_draw(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _three_lanes(ctx)

        resp = _view(logged_in_client, 1, "i7+i5")

        assert resp.status_code == 400
        assert resp.text == "Unknown heatmap kind. Reload the page."

    @pytest.mark.parametrize("lane", [0, 4, 9])
    def test_a_lane_with_no_heatmap(self, logged_in_client, fresh_app, lane):
        _app, ctx, _db = fresh_app
        _three_lanes(ctx)

        resp = _view(logged_in_client, lane, "i7")

        assert resp.status_code == 404
        assert resp.text == f"Lane {lane} has no heatmap. Reload the page."

    def test_a_run_that_is_not_there(self, logged_in_client, fresh_app):
        resp = logged_in_client.get("/runs/no-such-run/validation/heatmap",
                                    params={"lane": 1, "kind": "i7"})

        assert resp.status_code == 404
