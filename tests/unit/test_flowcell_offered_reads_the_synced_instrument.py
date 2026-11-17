"""The flow cell check reads the instrument's synced flow cells (review
2026-10-28, tests-health W13).

A Draft's flow cell must be one its instrument offers, and the instrument a
lab uses is the synced one. The check read the synced flow cells, but no test
held it to them: reading the built-in list instead passed the whole suite,
and would refuse a flow cell the lab's file adds and pass one it took away.
"""

from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun
from seqsetup.services.validation import ValidationService


class _Synced:
    """An instrument config whose NovaSeq X offers only a 12B."""

    def get_custom_flowcells(self, name):
        if name == "NovaSeq X Series":
            return [{"name": "12B", "lanes": 4, "reads": 1, "reagent_kits": [300]}]
        return []


def _errors(flowcell):
    run = SequencingRun(id="w13", run_name="W13", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type=flowcell, run_cycles=RunCycles(151, 151, 10, 10))
    return [e.category for e in ValidationService._validate_flowcell_offered(run, _Synced())]


class TestTheSyncedList:
    def test_a_flowcell_only_the_synced_instrument_offers_is_taken(self):
        assert _errors("12B") == []

    def test_a_built_in_flowcell_the_synced_instrument_left_out_is_an_error(self):
        assert _errors("10B") == ["flowcell_not_offered"]
