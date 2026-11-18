"""The worksheet import asks the LIMS before it takes the run's turn
(review 2026-10-28, concurrency; the user's choice of 2026-11-18).

The previews and the LIMS lists hold no turn, so a slow LIMS answer does not
hold up the person's own saves (fresh review of 057748e, P3-2). The import
still took the turn with its run and asked the LIMS inside it: a row save
made meanwhile waited, and was refused after TURN_WAIT_SECONDS. The import
now asks the LIMS first, then takes the turn, loads the run again and builds
its plan from the run as it is then, so a change saved meanwhile is in the
plan it compares with the preview's.
"""

import re
import threading

from seqsetup.models.sample import Sample
from seqsetup.models.sample_api_config import SampleApiConfig
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun
from seqsetup.services import run_turns
from seqsetup.services import sample_api as sample_api_module

from .conftest import hold_edit_lock

ORIGIN = {"Origin": "http://testserver"}
RUN = "review-conc-import"


def _setup(ctx, monkeypatch, sample_ids=("PAT1",)):
    run = SequencingRun(id=RUN, run_name="Imp", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B", run_cycles=RunCycles(151, 151, 10, 10))
    for k, sid in enumerate(sample_ids, start=1):
        run.add_sample(Sample(id=f"s{k}", sample_id=sid, lanes=[1]))
    ctx.run_repo.save(run)
    hold_edit_lock(ctx, RUN)
    ctx.sample_api_config_repo.save(SampleApiConfig(
        base_url="https://lims.example.org/api", enabled=True))


def test_a_sample_added_while_the_import_waits_is_in_its_plan(
        logged_in_client, fresh_app, monkeypatch):
    """A paste in another tab adds the worksheet's sample while the import
    waits on the LIMS: the import's plan, built in its turn, skips it, so it
    is not the preview's and nothing is added twice."""
    _app, ctx, _db = fresh_app
    _setup(ctx, monkeypatch)

    def lims(url, api_key=""):
        if "/worksheets/" in url:
            if armed:
                stored = ctx.run_repo.get_by_id(RUN)
                stored.add_sample(Sample(id="s9", sample_id="P1", lanes=[1]))
                ctx.run_repo.save(stored)
            return [{"sample_id": "P1", "test_id": "WGS"}]
        return [{"id": "W1"}]

    armed = False
    monkeypatch.setattr(sample_api_module, "_api_get", lims)
    shown = logged_in_client.get(f"/runs/{RUN}/samples/preview-worklist",
                                 params={"worklist_id": "W1", "lanes": ["1"]}).text
    plan = re.search(r'name="plan" value="([^"]*)"', shown).group(1)
    armed = True
    answer = logged_in_client.post(f"/runs/{RUN}/samples/fetch-worklist",
                                   data={"worklist_id": "W1", "plan": plan, "lanes": ["1"]},
                                   headers=ORIGIN)
    assert answer.status_code == 409
    assert [s.sample_id for s in ctx.run_repo.get_by_id(RUN).samples] == ["PAT1", "P1"]


def test_a_row_save_lands_while_the_import_waits_on_the_lims(
        logged_in_client, fresh_app, monkeypatch):
    _app, ctx, _db = fresh_app
    run = SequencingRun(id=RUN, run_name="Imp", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B", run_cycles=RunCycles(151, 151, 10, 10))
    run.add_sample(Sample(id="s1", sample_id="PAT1", lanes=[1]))
    ctx.run_repo.save(run)
    hold_edit_lock(ctx, RUN)
    ctx.sample_api_config_repo.save(SampleApiConfig(
        base_url="https://lims.example.org/api", enabled=True))

    slow = threading.Event()
    asked, answer_now = threading.Event(), threading.Event()

    def lims(url, api_key=""):
        if "/worksheets/" in url:
            if slow.is_set():
                asked.set()
                answer_now.wait(timeout=30)
            return [{"sample_id": "P1", "test_id": "WGS"}]
        return [{"id": "W1"}]

    monkeypatch.setattr(sample_api_module, "_api_get", lims)
    monkeypatch.setattr(run_turns, "TURN_WAIT_SECONDS", 0.5)

    shown = logged_in_client.get(f"/runs/{RUN}/samples/preview-worklist",
                                 params={"worklist_id": "W1", "lanes": ["1"]}).text
    plan = re.search(r'name="plan" value="([^"]*)"', shown).group(1)
    slow.set()

    results = {}

    def do_import():
        results["import"] = logged_in_client.post(
            f"/runs/{RUN}/samples/fetch-worklist",
            data={"worklist_id": "W1", "plan": plan, "lanes": ["1"]}, headers=ORIGIN)

    def do_row_save():
        results["row"] = logged_in_client.post(
            f"/runs/{RUN}/samples/s1/settings",
            data={"barcode_mismatches_index1": "0", "target_setting": "1"}, headers=ORIGIN)

    importer = threading.Thread(target=do_import)
    saver = threading.Thread(target=do_row_save)
    with logged_in_client:
        importer.start()
        try:
            assert asked.wait(timeout=30), "the import never asked the LIMS"
            saver.start()
            saver.join(timeout=20)
        finally:
            answer_now.set()
            importer.join(timeout=60)
            if saver.ident:
                saver.join(timeout=60)

    assert results["import"].status_code == 200
    assert results["row"].status_code == 200, (
        f"row save refused while the import waited on the LIMS: "
        f"{results['row'].status_code} {results['row'].text[:200]}")
