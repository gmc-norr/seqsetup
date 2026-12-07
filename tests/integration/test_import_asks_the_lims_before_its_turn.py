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


def test_a_lane_the_flowcell_lost_while_the_import_waits_is_refused(
        logged_in_client, fresh_app, monkeypatch):
    """The preview is for lane 8 of a 10B. While the import waits on the
    LIMS another tab picks the two-lane 1.5B. The lanes are checked against
    the run as it is in the import's turn, so lane 8 is refused and nothing
    is added (outside review of 8d8afb8, finding 1: it was saved)."""
    _app, ctx, _db = fresh_app
    _setup(ctx, monkeypatch)

    def lims(url, api_key=""):
        if "/worksheets/" in url:
            if armed:
                stored = ctx.run_repo.get_by_id(RUN)
                stored.flowcell_type = "1.5B"
                ctx.run_repo.save(stored)
            return [{"sample_id": "P1", "test_id": "WGS"}]
        return [{"id": "W1"}]

    armed = False
    monkeypatch.setattr(sample_api_module, "_api_get", lims)
    shown = logged_in_client.get(f"/runs/{RUN}/samples/preview-worklist",
                                 params={"worklist_id": "W1", "lanes": ["8"]}).text
    plan = re.search(r'name="plan" value="([^"]*)"', shown).group(1)
    armed = True
    answer = logged_in_client.post(f"/runs/{RUN}/samples/fetch-worklist",
                                   data={"worklist_id": "W1", "plan": plan, "lanes": ["8"]},
                                   headers=ORIGIN)
    assert answer.status_code == 400, answer.text[:300]
    assert "between 1 and 2" in answer.text
    stored = ctx.run_repo.get_by_id(RUN)
    assert stored.flowcell_type == "1.5B"
    assert [(s.sample_id, s.lanes) for s in stored.samples] == [("PAT1", [1])]


def test_the_lims_is_asked_once_and_before_the_turn(logged_in_client, fresh_app, monkeypatch):
    """One import asks the LIMS for the worksheet once, holding no turn."""
    _app, ctx, _db = fresh_app
    _setup(ctx, monkeypatch)
    asked_holding = []

    def lims(url, api_key=""):
        if "/worksheets/" in url:
            asked_holding.append(RUN in run_turns._turns)
            return [{"sample_id": "P1", "test_id": "WGS"}]
        return [{"id": "W1"}]

    monkeypatch.setattr(sample_api_module, "_api_get", lims)
    shown = logged_in_client.get(f"/runs/{RUN}/samples/preview-worklist",
                                 params={"worklist_id": "W1", "lanes": ["1"]}).text
    plan = re.search(r'name="plan" value="([^"]*)"', shown).group(1)
    del asked_holding[:]
    answer = logged_in_client.post(f"/runs/{RUN}/samples/fetch-worklist",
                                   data={"worklist_id": "W1", "plan": plan, "lanes": ["1"]},
                                   headers=ORIGIN)
    assert answer.status_code == 200
    assert asked_holding == [False]
    assert [s.sample_id for s in ctx.run_repo.get_by_id(RUN).samples] == ["PAT1", "P1"]


def test_the_import_holds_no_worker_while_it_waits_for_the_turn(
        logged_in_client, fresh_app, monkeypatch):
    """One worker thread is free. A row save holds the run's turn and is
    about to ask for a worker; the import has its LIMS answer and waits for
    the turn. The import waits on the event loop, holding no worker, so the
    row save gets one and both land. It used to wait on a worker thread: the
    save held the turn and waited for a worker, the import held the worker
    and waited for the turn, until the import's wait ran out (outside review
    of 8d8afb8, finding 2)."""
    import asyncio
    from contextlib import asynccontextmanager

    import anyio.to_thread

    _app, ctx, _db = fresh_app
    _setup(ctx, monkeypatch)

    def lims(url, api_key=""):
        return [{"sample_id": "P1", "test_id": "WGS"}] if "/worksheets/" in url else [{"id": "W1"}]

    monkeypatch.setattr(sample_api_module, "_api_get", lims)
    shown = logged_in_client.get(f"/runs/{RUN}/samples/preview-worklist",
                                 params={"worklist_id": "W1", "lanes": ["1"]}).text
    plan = re.search(r'name="plan" value="([^"]*)"', shown).group(1)

    real_turn = run_turns.turn
    asks = []
    save_has_the_turn, import_waits, save_goes_on = (
        threading.Event(), threading.Event(), threading.Event())

    @asynccontextmanager
    async def watched_turn(run_id):
        """The real turn; the first to ask (the row save) stops with it held
        until the test lets it go on, the second (the import) says it waits."""
        asks.append(run_id)
        first = len(asks) == 1
        if not first:
            import_waits.set()
        async with real_turn(run_id):
            if first:
                save_has_the_turn.set()
                while not save_goes_on.is_set():
                    await asyncio.sleep(0.01)
            yield

    monkeypatch.setattr(run_turns, "turn", watched_turn)
    monkeypatch.setattr(run_turns, "TURN_WAIT_SECONDS", 3.0)

    async def one_worker():
        anyio.to_thread.current_default_thread_limiter().total_tokens = 1

    results = {}

    def do_row_save():
        results["row"] = logged_in_client.post(
            f"/runs/{RUN}/samples/s1/settings",
            data={"barcode_mismatches_index1": "0", "target_setting": "1"}, headers=ORIGIN)

    def do_import():
        results["import"] = logged_in_client.post(
            f"/runs/{RUN}/samples/fetch-worklist",
            data={"worklist_id": "W1", "plan": plan, "lanes": ["1"]}, headers=ORIGIN)

    saver = threading.Thread(target=do_row_save)
    importer = threading.Thread(target=do_import)
    with logged_in_client:
        logged_in_client.portal.call(one_worker)
        saver.start()
        try:
            assert save_has_the_turn.wait(timeout=30), "the row save never got the turn"
            importer.start()
            assert import_waits.wait(timeout=30), "the import never asked for the turn"
        finally:
            save_goes_on.set()
            saver.join(timeout=60)
            if importer.ident:
                importer.join(timeout=60)

    assert results["row"].status_code == 200, results["row"].text[:200]
    assert results["import"].status_code == 200, (
        f"the import was refused: {results['import'].status_code} {results['import'].text[:200]}")
    stored = ctx.run_repo.get_by_id(RUN)
    assert [s.sample_id for s in stored.samples] == ["PAT1", "P1"]
    assert stored.samples[0].barcode_mismatches_index1 == 0


def _preview_plan(client, monkeypatch):
    def lims(url, api_key=""):
        return [{"sample_id": "P1", "test_id": "WGS"}] if "/worksheets/" in url else [{"id": "W1"}]
    monkeypatch.setattr(sample_api_module, "_api_get", lims)
    shown = client.get(f"/runs/{RUN}/samples/preview-worklist",
                       params={"worklist_id": "W1", "lanes": ["1"]}).text
    return re.search(r'name="plan" value="([^"]*)"', shown).group(1)


def test_a_refusal_before_the_turn_is_shown_while_a_save_holds_it(
        logged_in_client, fresh_app, monkeypatch):
    """The LIMS answers with an error while a row save holds the turn. The
    import has nothing to save, so it takes no turn and shows the LIMS's
    error. It queued for the turn and answered the generic 'still being
    saved' 409 once its wait ran out (outside review of 1ce4689, finding 1)."""
    _app, ctx, _db = fresh_app
    _setup(ctx, monkeypatch)
    plan = _preview_plan(logged_in_client, monkeypatch)
    monkeypatch.setattr(sample_api_module, "fetch_worklist_samples",
                        lambda cfg, wid: (False, "LIMS is down", None))
    held, release = threading.Event(), threading.Event()
    real_save = ctx.run_repo.save

    def slow_save(run):
        held.set()
        release.wait(30)
        return real_save(run)

    monkeypatch.setattr(ctx.run_repo, "save", slow_save)
    monkeypatch.setattr(run_turns, "TURN_WAIT_SECONDS", 0.5)
    out = {}
    row = threading.Thread(target=lambda: out.setdefault("row", logged_in_client.post(
        f"/runs/{RUN}/samples/s1/settings",
        data={"barcode_mismatches_index1": "0", "target_setting": "1"}, headers=ORIGIN)))
    with logged_in_client:
        row.start()
        assert held.wait(20)
        answer = logged_in_client.post(f"/runs/{RUN}/samples/fetch-worklist",
                                       data={"worklist_id": "W1", "plan": plan, "lanes": ["1"]},
                                       headers=ORIGIN)
        release.set()
        row.join(30)
    assert answer.status_code == 400
    assert "Failed to fetch worklist samples: LIMS is down" in answer.text
    assert out["row"].status_code == 200
    assert [s.sample_id for s in ctx.run_repo.get_by_id(RUN).samples] == ["PAT1"]


def test_a_plan_sent_as_a_file_is_refused_before_the_lims_is_asked(
        logged_in_client, fresh_app, monkeypatch):
    """The plan is a form field the import reads before it asks the LIMS:
    a file in its place was refused 422 only after the LIMS had been asked
    (outside review of 1ce4689, finding 3)."""
    _app, ctx, _db = fresh_app
    _setup(ctx, monkeypatch)
    _preview_plan(logged_in_client, monkeypatch)
    asked = []

    def fetch(cfg, wid):
        asked.append(wid)
        return True, "", [{"sample_id": "P1", "test_id": "WGS"}]

    monkeypatch.setattr(sample_api_module, "fetch_worklist_samples", fetch)
    answer = logged_in_client.post(f"/runs/{RUN}/samples/fetch-worklist",
                                   data={"worklist_id": "W1", "lanes": ["1"]},
                                   files={"plan": ("p.txt", b"x", "text/plain")}, headers=ORIGIN)
    assert answer.status_code == 422
    assert asked == []
    assert [s.sample_id for s in ctx.run_repo.get_by_id(RUN).samples] == ["PAT1"]


def test_a_plan_sent_as_text_still_asks_the_lims_once(logged_in_client, fresh_app, monkeypatch):
    """Control for the test above: the same request with the plan as text."""
    _app, ctx, _db = fresh_app
    _setup(ctx, monkeypatch)
    plan = _preview_plan(logged_in_client, monkeypatch)
    asked = []

    def fetch(cfg, wid):
        asked.append(wid)
        return True, "", [{"sample_id": "P1", "test_id": "WGS"}]

    monkeypatch.setattr(sample_api_module, "fetch_worklist_samples", fetch)
    answer = logged_in_client.post(f"/runs/{RUN}/samples/fetch-worklist",
                                   data={"worklist_id": "W1", "plan": plan, "lanes": ["1"]},
                                   headers=ORIGIN)
    assert answer.status_code == 200
    assert asked == ["W1"]
    assert [s.sample_id for s in ctx.run_repo.get_by_id(RUN).samples] == ["PAT1", "P1"]
