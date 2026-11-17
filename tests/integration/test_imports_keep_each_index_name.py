"""A paste and a worksheet import keep the i5's own name, and an import adds
a sample ID once (review 2026-10-28, tests-health R06, R52, R53).

Every test of the paste and the LIMS import checked the i5's sequence but not
its name: either route storing the i7's name on the i5 passed the whole
suite. The name is what the Index column and the sample row show, so a pair
shown "D701 / D701" would hide which i5 the sample has. And the worksheet
import skips a sample ID already added from the same worksheet; the LIMS
reader refuses a worksheet that names one twice before the import sees it,
so that guard is reached only if a later reader lets one through -- the test
hands the import such rows directly.
"""

from seqsetup.models.sample_api_config import SampleApiConfig
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun
from seqsetup.routes import samples as sample_routes

from .conftest import add_pasted, hold_edit_lock

ORIGIN = {"Origin": "http://testserver"}
ROW = {"sample_id": "S1", "index_i7": "ATTACTCG", "i7_name": "D701",
       "index_i5": "TATAGCCT", "i5_name": "D501"}


def _run(ctx):
    run = SequencingRun(id="names", run_name="Names", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B", run_cycles=RunCycles(151, 151, 8, 8))
    ctx.run_repo.save(run)
    hold_edit_lock(ctx, "names")
    return run


class TestTheI5KeepsItsName:
    def test_a_paste(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx)
        paste = "\t".join(ROW) + "\n" + "\t".join(ROW.values()) + "\n"
        answer = add_pasted(logged_in_client, "names", {"paste_data": paste, "lanes": ["1"]})
        assert answer.status_code == 200, answer.text[:300]
        (sample,) = ctx.run_repo.get_by_id("names").samples
        assert (sample.index1_name, sample.index2_name) == ("D701", "D501")

    def test_a_worksheet_import(self, fresh_app):
        _app, ctx, _db = fresh_app
        run = _run(ctx)
        new, skipped = sample_routes._plan_worklist_import(run, [dict(ROW)], SampleApiConfig(),
                                                           "WS1", [1])
        assert [(s.index1_name, s.index2_name) for s in new] == [("D701", "D501")]


class TestAWorksheetImportAddsAnIdOnce:
    def test_a_second_row_with_one_id_is_skipped(self, fresh_app, monkeypatch):
        from seqsetup.services import sample_api
        _app, ctx, _db = fresh_app
        run = _run(ctx)
        rows = [dict(ROW), dict(ROW, index_i7="GGGGGGGG")]
        parsed = [{"sample_id": "S1", "index1_sequence": "ATTACTCG"},
                  {"sample_id": "S1", "index1_sequence": "GGGGGGGG"}]
        monkeypatch.setattr(sample_api, "parse_api_samples", lambda raw, config: parsed)
        new, skipped = sample_routes._plan_worklist_import(run, rows, SampleApiConfig(), "WS1", [1])
        assert [s.index1_sequence for s in new] == ["ATTACTCG"]
        assert skipped == ["S1"]
