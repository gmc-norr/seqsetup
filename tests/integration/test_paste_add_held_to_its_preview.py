"""A paste's Add saves only what its preview showed, as the worklist import
does (review 2026-10-28, B8).

The preview says of a row already in the run "Already in this run. The one in
the run is kept." and offers "Add 1 sample". If that sample was deleted in the
person's other tab before Add was pressed, Add put the pasted row in -- with
the paste's index -- and said "Added 2 samples": the preview's "Adds exactly
what is shown here" was not checked. The preview now carries the plan's
signature and Add refuses (409, nothing added) when its own plan differs, or
(400) when it is sent none.
"""

from seqsetup.models.index import Index, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun

from .conftest import hold_edit_lock, paste_plan

ORIGIN = {"Origin": "http://testserver"}
RUN = "drift-run"
TEXT = "sample_id,index_i7\nS1,TTTTGGGG\nS2,ACACACAC\n"
FORM = {"paste_data": TEXT, "lanes": ["1"], "default_test_id": ""}


def _run_with_s1(ctx):
    run = SequencingRun(id=RUN, run_name="Drift", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B", run_cycles=RunCycles(151, 151, 8, 8))
    old = Sample(id="s1", sample_id="S1", lanes=[1])
    old.assign_index1(Index(name="X", sequence="CCCCAAAA", index_type=IndexType.I7))
    run.add_sample(old)
    ctx.run_repo.save(run)
    hold_edit_lock(ctx, RUN)


def _stored(ctx):
    return {s.sample_id: s.index1_sequence for s in ctx.run_repo.get_by_id(RUN).samples}


class TestAddIsHeldToItsPreview:

    def test_add_adds_what_its_preview_showed(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run_with_s1(ctx)
        plan = paste_plan(logged_in_client, RUN, FORM)

        add = logged_in_client.post(f"/runs/{RUN}/samples/bulk", data={**FORM, "plan": plan},
                                    headers=ORIGIN)

        assert add.status_code == 200, add.text[:300]
        assert "Added 1 sample" in add.text
        assert _stored(ctx) == {"S1": "CCCCAAAA", "S2": "ACACACAC"}

    def test_add_refuses_when_the_run_moved_since_the_preview(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run_with_s1(ctx)
        preview = logged_in_client.post(f"/runs/{RUN}/samples/preview", data=FORM, headers=ORIGIN)
        assert "The one in the run is kept." in preview.text
        assert "Add 1 sample<" in preview.text
        plan = paste_plan(logged_in_client, RUN, FORM)
        stored = ctx.run_repo.get_by_id(RUN)       # the other tab deletes S1
        stored.remove_sample("s1")
        ctx.run_repo.save(stored)
        before = ctx.run_repo.get_by_id(RUN).to_dict()

        add = logged_in_client.post(f"/runs/{RUN}/samples/bulk", data={**FORM, "plan": plan},
                                    headers=ORIGIN)

        assert add.status_code == 409, add.text[:300]
        assert "preview the paste again" in add.text
        assert ctx.run_repo.get_by_id(RUN).to_dict() == before

    def test_add_without_a_preview_is_refused(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run_with_s1(ctx)
        before = ctx.run_repo.get_by_id(RUN).to_dict()

        add = logged_in_client.post(f"/runs/{RUN}/samples/bulk", data=FORM, headers=ORIGIN)

        assert add.status_code == 400, add.text[:300]
        assert "Preview the paste first" in add.text
        assert ctx.run_repo.get_by_id(RUN).to_dict() == before

    def test_a_plan_of_another_paste_is_refused(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run_with_s1(ctx)
        other = {**FORM, "paste_data": "sample_id,index_i7\nS3,GGGGTTTT\n"}
        plan = paste_plan(logged_in_client, RUN, other)
        before = ctx.run_repo.get_by_id(RUN).to_dict()

        add = logged_in_client.post(f"/runs/{RUN}/samples/bulk", data={**FORM, "plan": plan},
                                    headers=ORIGIN)

        assert add.status_code == 409, add.text[:300]
        assert ctx.run_repo.get_by_id(RUN).to_dict() == before
