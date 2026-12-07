"""The Check page's heatmap legend and Color Balance tab claim only what is
true (review 2026-10-28, ui-pages).

The legend marked distances 0, 1 and 2 as "collision risk" on every run, but
which distances collide depends on the mismatch numbers (with 2 a distance of
3 or 4 collides too), and on the i7+i5 view no one line is right: it now
names no threshold and says the Issues tab lists every collision. The Color
Balance tab button was switched off with the title "No indexed samples" when
the instrument states no dye channels, so the tab's own reason could not be
read: it now opens.
"""

import re

from seqsetup.models.index import Index, IndexPair, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun
from seqsetup.models.validation import ValidationResult

from .conftest import seed_profiles


def _run(ctx, run_id, pairs, mismatches=1):
    seed_profiles(ctx)
    run = SequencingRun(id=run_id, run_name=run_id,
                        instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B", run_cycles=RunCycles(151, 151, 8, 8),
                        barcode_mismatches_index1=mismatches,
                        barcode_mismatches_index2=mismatches)
    for k, (a, b) in enumerate(pairs):
        run.add_sample(Sample(sample_id=f"S{k}", test_id="WGS", test_version="1", lanes=[1],
                              barcode_mismatches_index1=mismatches,
                              barcode_mismatches_index2=mismatches,
                              index_pair=IndexPair(id=f"p{k}", name=f"p{k}",
                                  index1=Index(name=f"a{k}", sequence=a, index_type=IndexType.I7),
                                  index2=Index(name=f"b{k}", sequence=b, index_type=IndexType.I5))))
    ctx.run_repo.save(run)


class TestTheHeatmapLegendNamesNoThreshold:
    """Distances 3 apart collide with mismatches 2; the legend said they were safe."""

    def test_no_distance_is_called_a_collision_risk(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, "mm2", [("ACGTACGT", "TTGGCCAA"), ("ACGTAGCA", "TTGGCGTT")], mismatches=2)
        page = logged_in_client.get("/runs/mm2/validation").text
        assert "collision-detail" in page, "the Issues tab lists the collision"
        legend = re.search(r'<div class="heatmap-legend">(.*?)</div>', page, re.S).group(1)
        assert "⚠" not in legend
        assert "collision risk" not in legend
        assert "The Issues tab lists every collision" in legend


class TestTheColorBalanceTabOpensToSayWhy:
    """Colour balance on, no dye channels: the tab's body says why."""

    def test_the_tab_is_not_switched_off(self, logged_in_client, fresh_app, monkeypatch):
        from seqsetup.routes import validation as vroute
        _app, ctx, _db = fresh_app
        _run(ctx, "noch", [("ATTACTCG", "ATAGAGGC"), ("TCCGGAGA", "CCTATCCT")])
        monkeypatch.setattr(vroute, "_validate_run", lambda run, ctx: ValidationResult(
            duplicate_sample_ids=[], index_collision_groups=[], distance_matrices={},
            color_balance_enabled=True, channel_config=None))
        page = logged_in_client.get("/runs/noch/validation").text
        assert not re.search(r'<button type="button" disabled[^>]*>\s*Color Balance', page)
        assert "activeTab = 'colorbalance'" in page
        assert "this instrument's settings state no dye channels" in page

    def test_with_no_indexed_samples_it_stays_off(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, "none", [])
        page = logged_in_client.get("/runs/none/validation").text
        assert re.search(
            r'<button type="button" disabled[^>]*title="No indexed samples">\s*Color Balance', page)
