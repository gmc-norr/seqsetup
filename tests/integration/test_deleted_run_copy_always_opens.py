"""A kept copy of a deleted run opens even when this version cannot read it
(review 2026-10-28, ui-pages).

A copy is the record of a run that is gone. One holding a value today's
models refuse -- an instrument a later release no longer knows -- was listed
on Admin > Deleted runs, but its own page and its history answered 500. The
page now says the run cannot be read by this version and shows the stored
record as it was kept; the history opens as before.
"""

import html

import pytest

from seqsetup.models.deleted_run import DeletedRun
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, RunStatus, SequencingRun
from seqsetup.utils.clock import utcnow


def _kept_copy(ctx, db, platform=None):
    run = SequencingRun(id="gone", run_name="Gone run", status=RunStatus.ARCHIVED,
                        instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B", run_cycles=RunCycles(151, 151, 10, 10))
    run.add_sample(Sample(id="s1", sample_id="PAT-1", lanes=[1]))
    copy = DeletedRun.of(run, "admin-test", utcnow())
    copy.copy_id = "copy-1"
    ctx.deleted_run_repo.start(copy)
    ctx.deleted_run_repo.mark_completed("copy-1", utcnow())
    if platform:
        db["deleted_runs"].update_one({"_id": "copy-1"},
                                      {"$set": {"run.instrument_platform": platform}})


class TestACopyThisVersionCannotRead:
    """Its stored instrument is one this version does not know."""

    def test_the_page_opens_and_shows_the_stored_record(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db, platform="NovaSeq Z Series")
        page = logged_in_client.get("/admin/deleted-runs/copy-1")
        assert page.status_code == 200
        text = html.unescape(page.text)
        assert "This version of SeqSetup cannot read this run" in text
        assert "Gone run" in text
        assert '"instrument_platform": "NovaSeq Z Series"' in text
        assert "PAT-1" in text

    def test_its_history_opens(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db, platform="NovaSeq Z Series")
        assert logged_in_client.get("/admin/deleted-runs/copy-1/history").status_code == 200


class TestACopyThisVersionReads:
    """The ordinary case is drawn as before."""

    def test_the_page_shows_the_run(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db)
        text = html.unescape(logged_in_client.get("/admin/deleted-runs/copy-1").text)
        assert "cannot read this run" not in text
        assert "NovaSeq X Series, 10B" in text


BROKEN = {
    "a sample that is null": {"run.samples": [None]},
    "samples that are text": {"run.samples": "PAT-1"},
    "a sample that is a number": {"run.samples": [7]},
    "cycles that are a number": {"run.run_cycles": 5},
    "a status that is a list": {"run.status": ["archived"]},
    "lanes that are a number": {"run.samples.0.lanes": 3},
}


class TestACopyWithARecordOfTheWrongShape:
    """Whatever stops this version reading the kept run, the copy opens: a
    null among its samples raised an error the page did not expect, and the
    page and the history answered 500 (outside review of 8d8afb8, finding 8)."""

    @pytest.mark.parametrize("what", list(BROKEN))
    def test_the_page_opens_and_shows_the_stored_record(self, logged_in_client, fresh_app, what):
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db)
        db["deleted_runs"].update_one({"_id": "copy-1"}, {"$set": BROKEN[what]})
        page = logged_in_client.get("/admin/deleted-runs/copy-1")
        assert page.status_code == 200, what
        text = html.unescape(page.text)
        assert "This version of SeqSetup cannot read this run" in text
        assert "Gone run" in text

    @pytest.mark.parametrize("what", list(BROKEN))
    def test_its_history_opens(self, logged_in_client, fresh_app, what):
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db)
        db["deleted_runs"].update_one({"_id": "copy-1"}, {"$set": BROKEN[what]})
        assert logged_in_client.get("/admin/deleted-runs/copy-1/history").status_code == 200, what

    @pytest.mark.parametrize("what", list(BROKEN))
    def test_the_list_still_opens_and_names_it(self, logged_in_client, fresh_app, what):
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db)
        db["deleted_runs"].update_one({"_id": "copy-1"}, {"$set": BROKEN[what]})
        page = logged_in_client.get("/admin/deleted-runs")
        assert page.status_code == 200, what
        assert "Gone run" in html.unescape(page.text)


UNDRAWABLE = {
    "a created time that is a number": {"run.created_at": 5},
    "a changed time that is a number": {"run.updated_at": 5},
    "a created time that is a list": {"run.created_at": ["2026-01-01"]},
    "a changed time that is true": {"run.updated_at": True},
}


class TestACopyTheModelsReadAndThePageCannotDraw:
    """A created time stored as a number loads -- the model takes any value
    that is not text for it -- and the page then failed while it wrote the
    time: 500, though the list and the history opened (outside review of
    1ce4689, finding 5). A kept run the page cannot draw is shown as the
    stored record, like one the models cannot read -- but saying so, not
    that this version cannot read it: the page cannot tell a stored value
    from a fault of its own (outside review of 5e657ee, finding 4)."""

    @pytest.mark.parametrize("what", list(UNDRAWABLE))
    def test_the_models_read_it(self, fresh_app, what):
        """Control: these are not caught where the copy is loaded."""
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db)
        db["deleted_runs"].update_one({"_id": "copy-1"}, {"$set": UNDRAWABLE[what]})
        kept = db["deleted_runs"].find_one({"_id": "copy-1"})["run"]
        assert SequencingRun.from_dict(kept).run_name == "Gone run"

    @pytest.mark.parametrize("what", list(UNDRAWABLE))
    def test_the_page_opens_and_shows_the_stored_record(self, logged_in_client, fresh_app, what):
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db)
        db["deleted_runs"].update_one({"_id": "copy-1"}, {"$set": UNDRAWABLE[what]})
        page = logged_in_client.get("/admin/deleted-runs/copy-1")
        assert page.status_code == 200, what
        text = html.unescape(page.text)
        assert "This page could not draw this run" in text
        assert "cannot read this run" not in text
        assert "Gone run" in text
        assert "PAT-1" in text

    @pytest.mark.parametrize("what", list(UNDRAWABLE))
    def test_its_history_and_the_list_open(self, logged_in_client, fresh_app, what):
        _app, ctx, db = fresh_app
        _kept_copy(ctx, db)
        db["deleted_runs"].update_one({"_id": "copy-1"}, {"$set": UNDRAWABLE[what]})
        assert logged_in_client.get("/admin/deleted-runs/copy-1/history").status_code == 200, what
        listed = logged_in_client.get("/admin/deleted-runs")
        assert listed.status_code == 200, what
        assert "Gone run" in html.unescape(listed.text)
