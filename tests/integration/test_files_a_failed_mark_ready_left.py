"""A Mark Ready refused after some export files were written names them.

CLAUDE.md, Run state integrity: "Every file written is logged with the run id
and the file ids -- whether the write finished or failed part way -- and every
refusal after it names those ids in its audit row (``_files_left``)". A refusal on a read-back that differed named them in no
log line, and no refusal of the write itself named them in its audit row, so
the records left in an insert-only collection could be found only by reading
the collection (review LIFECYCLE-1). No data is lost either way; what was
missing is the trail to it.
"""

import logging

from .conftest import mark_ready
from .test_export_files_own_records import ORIGIN, records, seed_run
from .test_export_write_failures import _fail_on


def _log_lines(caplog) -> str:
    """The log without the audit rows: an audit row reaches the log too (and
    now names the files), so reading caplog whole would not tell the log line
    and the audit row apart -- and Admin > Logs keeps audit rows out."""
    return "\n".join(record.getMessage() for record in caplog.records
                      if not record.name.startswith("seqsetup.audit"))


def _denial(ctx, run_id, reason):
    for event in ctx.audit_event_repo.search(limit=50, event_prefix="run.status.denied"):
        if event.target == run_id and event.details.get("reason") == reason:
            return event
    return None


class TestAReadBackThatDiffers:

    def test_the_log_names_every_file_written(self, logged_in_client, fresh_app,
                                              monkeypatch, caplog):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-readback-log")
        _fail_on(monkeypatch, ctx, "json", how="readback")

        with caplog.at_level(logging.INFO):
            answer = mark_ready(logged_in_client, run_id, ORIGIN)

        assert answer.status_code == 500, answer.text[:300]
        left = [r["_id"] for r in records(ctx, run_id)]
        assert len(left) == 3, left   # v2, v1, and the json that read back wrong
        assert [file_id for file_id in left if file_id not in _log_lines(caplog)] == []

    def test_the_audit_row_names_every_file_written(self, logged_in_client, fresh_app,
                                                    monkeypatch):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-readback-audit")
        _fail_on(monkeypatch, ctx, "json", how="readback")

        mark_ready(logged_in_client, run_id, ORIGIN)

        event = _denial(ctx, run_id, "export_file_not_stored")
        assert event is not None
        assert sorted(event.details.get("export_files", [])) == sorted(
            r["_id"] for r in records(ctx, run_id)), event.details


class TestAnInsertThatFailsPartWay:

    def test_the_audit_row_names_every_file_written(self, logged_in_client, fresh_app,
                                                    monkeypatch):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-insert-audit")
        _fail_on(monkeypatch, ctx, "validation_pdf")

        mark_ready(logged_in_client, run_id, ORIGIN)

        event = _denial(ctx, run_id, "export_files_not_written")
        assert event is not None, [
            e.details for e in ctx.audit_event_repo.search(limit=20,
                                                           event_prefix="run.status.denied")]
        left = sorted(r["_id"] for r in records(ctx, run_id))
        named = sorted(event.details.get("export_files", []))
        assert len(left) == 4, left   # everything but the pdf
        # Every file that is there is named -- and the one whose insert raised
        # is named as well: a write can be applied and still lose its answer,
        # so naming an id that may not exist is the safe direction.
        assert set(left) <= set(named), (left, named)
        assert len(named) == 5, named

    def test_the_log_names_them_too(self, logged_in_client, fresh_app, monkeypatch, caplog):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-insert-log")
        _fail_on(monkeypatch, ctx, "validation_pdf")

        with caplog.at_level(logging.INFO):
            mark_ready(logged_in_client, run_id, ORIGIN)

        left = [r["_id"] for r in records(ctx, run_id)]
        assert [file_id for file_id in left if file_id not in _log_lines(caplog)] == []


class TestARefusalBeforeAnythingIsWritten:

    def test_names_no_file(self, logged_in_client, fresh_app, monkeypatch):
        """A file measured too large to store refuses the whole Mark Ready
        before a single insert, so there is nothing to name."""
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-nothing-written")
        monkeypatch.setattr("seqsetup.services.run_exports.MAX_EXPORT_FILE", 1024)

        mark_ready(logged_in_client, run_id, ORIGIN)

        event = _denial(ctx, run_id, "export_file_too_large")
        assert event is not None
        assert "export_files" not in event.details, event.details
        assert records(ctx, run_id) == []


class TestTheRunChangedOrWentAfterTheFilesWereWritten:
    """Two refusals wrote no audit row at all: the run was deleted while its
    files were made, and the last save lost the run's version check. Both
    leave all five files, named only in a log line (outside review of
    8d8afb8, finding 3). Each now writes its row, naming them."""

    def test_a_last_save_that_loses_the_version_check_names_the_files(
            self, logged_in_client, fresh_app, monkeypatch):
        from seqsetup.models.sequencing_run import RunStatus

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-save-conflict")
        real_save = ctx.run_repo.save
        theirs_saved = []

        def another_save_lands_first(run):
            """Someone else's save, between Mark Ready's last read of the run
            and its own save."""
            if run.id == run_id and run.status == RunStatus.READY and not theirs_saved:
                theirs = ctx.run_repo.get_by_id(run_id)
                theirs.touch(updated_by="other-user")
                real_save(theirs)
                theirs_saved.append(True)
            return real_save(run)

        monkeypatch.setattr(ctx.run_repo, "save", another_save_lands_first)

        answer = mark_ready(logged_in_client, run_id, ORIGIN)

        assert theirs_saved == [True]
        assert answer.status_code == 409, answer.text[:300]
        assert ctx.run_repo.get_by_id(run_id).status == RunStatus.DRAFT
        left = sorted(r["_id"] for r in records(ctx, run_id))
        assert len(left) == 5, left
        event = _denial(ctx, run_id, "run_changed_before_save")
        assert event is not None, [
            e.details for e in ctx.audit_event_repo.search(limit=20,
                                                           event_prefix="run.status.denied")]
        assert event.outcome == "denied"
        assert sorted(event.details.get("export_files", [])) == left

    def test_a_run_deleted_while_its_files_were_made_names_the_files(
            self, logged_in_client, fresh_app, monkeypatch):
        from .test_mark_ready_edit_during_export import _after_the_exports

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-run-deleted")
        calls = _after_the_exports(
            monkeypatch, lambda: ctx.run_repo.collection.delete_one({"_id": run_id}))

        answer = mark_ready(logged_in_client, run_id, ORIGIN)

        assert calls["n"] == 1
        assert answer.status_code == 409, answer.text[:300]
        assert ctx.run_repo.get_by_id(run_id) is None
        left = sorted(r["_id"] for r in records(ctx, run_id))
        assert len(left) == 5, left
        event = _denial(ctx, run_id, "run_deleted_during_export")
        assert event is not None, [
            e.details for e in ctx.audit_event_repo.search(limit=20,
                                                           event_prefix="run.status.denied")]
        assert sorted(event.details.get("export_files", [])) == left
