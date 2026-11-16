"""A lane with more indexed samples than a heatmap is drawn for says so.

The cap on the drawing (MAX_HEATMAP_SAMPLES) leaves out that lane's heatmap
while the collision checks still run on it, and the page said "No lanes
with multiple indexed samples" -- untrue for that run -- or, beside smaller
lanes, showed theirs without a word about the big one (outside review
2026-11-06, finding 6).
"""

import html as html_lib
import re

import pytest

from seqsetup.models.index import Index, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, SequencingRun
from seqsetup.services import index_collision_validator as icv

RUN = "heatmap-cap-run"
BASES = "ACGT"


def _seq(n, length=8):
    out = ""
    for _ in range(length):
        out += BASES[n % 4]
        n //= 4
    return out


def _sample(i, lane):
    sample = Sample(sample_id=f"L{lane}-S{i}", lanes=[lane])
    sample.assign_index1(Index(name=f"i7-{lane}-{i}", sequence=_seq(i + 50 * lane),
                               index_type=IndexType.I7))
    sample.assign_index2(Index(name=f"i5-{lane}-{i}", sequence=_seq(i + 50 * lane + 7),
                               index_type=IndexType.I5))
    return sample


def _page(client, ctx, counts):
    run = SequencingRun(id=RUN, run_name="Cap", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B")
    for lane, count in counts.items():
        for i in range(count):
            run.add_sample(_sample(i, lane))
    ctx.run_repo.save(run)
    answer = client.get(f"/runs/{RUN}/validation")
    assert answer.status_code == 200
    return html_lib.unescape(answer.text)


@pytest.fixture
def cap_of_three(monkeypatch):
    monkeypatch.setattr(icv, "MAX_HEATMAP_SAMPLES", 3)


@pytest.mark.usefixtures("cap_of_three")
class TestALaneOverTheCap:

    def test_alone_the_tab_opens_to_say_why(self, logged_in_client, fresh_app):
        """The tab was off, so the lane's own line inside it could not be read;
        only the button's title said anything (outside review of a1bc4f6,
        finding 4)."""
        _app, ctx, _db = fresh_app

        page = _page(logged_in_client, ctx, {1: 4})

        assert "No lanes with multiple indexed samples" not in page
        (button,) = re.findall(r"<button[^>]*>\s*Heatmaps\s*</button>", page)
        assert "disabled" not in button
        assert "activeTab = 'heatmaps'" in button
        assert ("Lane 1 has 4 indexed samples, more than the 3 a heatmap is drawn for, "
                "so it has none here. The collision checks still ran on it.") in page
        assert 'id="heatmap-view"' not in page

    def test_beside_a_smaller_lane_it_is_named(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app

        page = _page(logged_in_client, ctx, {1: 4, 2: 2})

        assert ("Lane 1 has 4 indexed samples, more than the 3 a heatmap is drawn for, "
                "so it has none here. The collision checks still ran on it.") in page
        assert "Lane 2" in page
        assert "Lane 2 has" not in page

    def test_a_lane_at_the_cap_is_drawn_and_not_named(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app

        page = _page(logged_in_client, ctx, {1: 3})

        assert "more than the 3 a heatmap is drawn for" not in page
        assert "No heatmap is drawn for" not in page


class TestNoLaneToCompare:

    def test_one_sample_keeps_the_old_reason(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app

        page = _page(logged_in_client, ctx, {1: 1})

        assert 'title="No lanes with multiple indexed samples"' in page
        (button,) = re.findall(r"<button[^>]*>\s*Heatmaps\s*</button>", page)
        assert "disabled" in button
