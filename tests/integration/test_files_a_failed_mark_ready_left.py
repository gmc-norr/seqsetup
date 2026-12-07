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

import pytest
from starlette.testclient import TestClient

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


def _denials(ctx, run_id) -> list:
    """The run's refusal reasons, without the two questions ``mark_ready``
    answers on the way (each is asked, and recorded, before any file)."""
    return [event.details.get("reason")
            for event in ctx.audit_event_repo.search(limit=50, event_prefix="run.status.denied")
            if event.target == run_id
            and not event.details.get("reason", "").endswith("_unconfirmed")]


# Each step Mark Ready takes between writing the files and saving the run:
# (the object that holds it, its name).
STEPS_AFTER_THE_FILES = {
    "reading the run again": lambda ctx, runs: (ctx.run_repo, "get_by_id"),
    "reading the instrument's switch": lambda ctx, runs: (ctx.instrument_definition_repo, "get_by_name"),
    "checking the edit lock": lambda ctx, runs: (ctx.edit_lock_repo, "touch"),
    "reading the sync's note": lambda ctx, runs: (ctx.profile_sync_config_repo, "writing_note"),
    "putting the files on the run": lambda ctx, runs: (runs, "_set_ready_fields"),
    "saving the run": lambda ctx, runs: (ctx.run_repo, "save"),
}


def _fails_once_the_files_are_written(monkeypatch, ctx, step) -> dict:
    """Make ``step`` raise, but only after ``write_exports`` has returned.
    Returns the switch: set ``on`` to False to have the step work again."""
    from seqsetup.routes import runs

    switch = {"on": False, "raised": 0}
    real_write = runs.write_exports

    def write_then_arm(*args, **kwargs):
        written = real_write(*args, **kwargs)
        switch["on"] = True
        return written

    holder, name = STEPS_AFTER_THE_FILES[step](ctx, runs)
    real_step = getattr(holder, name)

    def step_or_error(*args, **kwargs):
        if switch["on"]:
            switch["raised"] += 1
            raise RuntimeError("the server went away")
        return real_step(*args, **kwargs)

    monkeypatch.setattr(runs, "write_exports", write_then_arm)
    monkeypatch.setattr(holder, name, step_or_error)
    return switch


def _unknown_outcomes(ctx, run_id) -> list:
    return [event for event in ctx.audit_event_repo.search(limit=50, event_prefix="run.status.failed")
            if event.target == run_id]


def _status_changes(ctx, run_id) -> list:
    return [event for event in ctx.audit_event_repo.search(limit=50, event_prefix="run.status.changed")
            if event.target == run_id]


class TestAnErrorAfterTheFilesWereWritten:
    """A refusal after the files names them in its audit row; an error did
    not. A database error at the last save answered 500 and left five files
    no audit row named (outside review of 1ce4689, finding 6). Whatever
    fails between the files being written and the run being saved as Ready
    now writes one row that names them. It is not a refusal: an error at the
    save may come after the database applied it, so the row says the outcome
    is unknown, never "denied" (outside review of 5e657ee, finding 1)."""

    @pytest.mark.parametrize("step", list(STEPS_AFTER_THE_FILES))
    def test_the_audit_row_names_every_file_written(self, logged_in_client, fresh_app,
                                                    monkeypatch, step):
        from seqsetup.models.sequencing_run import RunStatus

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-error")
        switch = _fails_once_the_files_are_written(monkeypatch, ctx, step)
        client = TestClient(logged_in_client.app, base_url="http://testserver",
                            raise_server_exceptions=False, cookies=logged_in_client.cookies)

        answer = mark_ready(client, run_id, ORIGIN)

        switch["on"] = False
        assert switch["raised"] == 1, step
        assert answer.status_code == 500, (step, answer.text[:300])
        assert ctx.run_repo.get_by_id(run_id).status == RunStatus.DRAFT
        left = sorted(r["_id"] for r in records(ctx, run_id))
        assert len(left) == 5, left
        assert _denials(ctx, run_id) == [], step
        [event] = _unknown_outcomes(ctx, run_id)
        assert event.outcome == "unknown"
        assert event.details["reason"] == "failed_after_export_files_written"
        assert event.details["attempted_status"] == "ready"
        assert sorted(event.details["export_files"]) == left

    def test_a_refusal_that_wrote_its_own_row_gets_no_second_one(
            self, logged_in_client, fresh_app, monkeypatch):
        """Control: one row for one refused Mark Ready."""
        from .test_mark_ready_edit_during_export import _after_the_exports

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-one-row")
        _after_the_exports(
            monkeypatch, lambda: ctx.run_repo.collection.delete_one({"_id": run_id}))

        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 409
        assert _denials(ctx, run_id) == ["run_deleted_during_export"]
        assert _unknown_outcomes(ctx, run_id) == []

    def test_an_error_that_left_no_file_writes_no_such_row(
            self, logged_in_client, fresh_app, monkeypatch):
        """Control: back to Draft writes no file, so its failed save names
        none."""
        from seqsetup.models.sequencing_run import RunStatus

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-nothing")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        assert ctx.run_repo.get_by_id(run_id).status == RunStatus.READY

        def save_fails(run):
            raise RuntimeError("the server went away")

        monkeypatch.setattr(ctx.run_repo, "save", save_fails)
        client = TestClient(logged_in_client.app, base_url="http://testserver",
                            raise_server_exceptions=False, cookies=logged_in_client.cookies)
        answer = client.post(f"/runs/{run_id}/status/draft", headers=ORIGIN)

        assert answer.status_code == 500, answer.text[:300]
        assert _denials(ctx, run_id) == []
        assert _unknown_outcomes(ctx, run_id) == []


class TestASaveTheDatabaseAppliedButDidNotConfirm:
    """The database applied the Ready save and the answer was lost on the
    way back: the run is Ready and serves the files, and the audit row said
    it was denied (outside review of 5e657ee, finding 1). The row now says
    the outcome is unknown and names the files."""

    def test_the_row_does_not_call_a_ready_run_denied(self, logged_in_client, fresh_app,
                                                       monkeypatch):
        from seqsetup.models.sequencing_run import RunStatus

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-applied")
        real_save = ctx.run_repo.save

        def applied_then_lost(run):
            real_save(run)
            raise RuntimeError("the connection closed before the answer came")

        from seqsetup.routes import runs
        real_write = runs.write_exports

        def write_then_arm(*args, **kwargs):
            written = real_write(*args, **kwargs)
            monkeypatch.setattr(ctx.run_repo, "save", applied_then_lost)
            return written

        monkeypatch.setattr(runs, "write_exports", write_then_arm)
        client = TestClient(logged_in_client.app, base_url="http://testserver",
                            raise_server_exceptions=False, cookies=logged_in_client.cookies)

        answer = mark_ready(client, run_id, ORIGIN)

        assert answer.status_code == 500, answer.text[:300]
        stored = ctx.run_repo.get_by_id(run_id)
        assert stored.status == RunStatus.READY
        assert _denials(ctx, run_id) == []
        [event] = _unknown_outcomes(ctx, run_id)
        assert event.outcome == "unknown"
        assert sorted(event.details["export_files"]) == sorted(
            entry["id"] for entry in stored.exports.values())


class TestAnErrorAfterTheReadySave:
    """Mark Ready saved the run, then freeing its edit lock failed: the
    answer was 500 and the run Ready, with no row saying it went Ready
    (outside review of 5e657ee, finding 2). The success row is written
    even when freeing or granting the edit lock fails."""

    def test_the_success_row_is_written(self, logged_in_client, fresh_app, monkeypatch):
        from seqsetup.models.sequencing_run import RunStatus
        from seqsetup.routes import runs

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-lock")

        def release_fails(*args, **kwargs):
            raise RuntimeError("the server went away")

        monkeypatch.setattr(runs.edit_locks, "release", release_fails)
        client = TestClient(logged_in_client.app, base_url="http://testserver",
                            raise_server_exceptions=False, cookies=logged_in_client.cookies)

        answer = mark_ready(client, run_id, ORIGIN)

        assert answer.status_code == 500, answer.text[:300]
        assert ctx.run_repo.get_by_id(run_id).status == RunStatus.READY
        [event] = _status_changes(ctx, run_id)
        assert event.details["to_status"] == "ready"
        assert _denials(ctx, run_id) == []
        assert _unknown_outcomes(ctx, run_id) == []

    def test_an_error_granting_the_lock_on_back_to_draft_still_writes_the_row(
            self, logged_in_client, fresh_app, monkeypatch):
        from seqsetup.models.sequencing_run import RunStatus
        from seqsetup.routes import runs

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-grant")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200

        def grant_fails(*args, **kwargs):
            raise RuntimeError("the server went away")

        monkeypatch.setattr(runs.edit_locks, "grant", grant_fails)
        client = TestClient(logged_in_client.app, base_url="http://testserver",
                            raise_server_exceptions=False, cookies=logged_in_client.cookies)

        answer = client.post(f"/runs/{run_id}/status/draft", headers=ORIGIN)

        assert answer.status_code == 500, answer.text[:300]
        assert ctx.run_repo.get_by_id(run_id).status == RunStatus.DRAFT
        assert sorted(event.details["to_status"] for event in _status_changes(ctx, run_id)) == [
            "draft", "ready"]


def _another_session_acts_while_the_row_is_written(monkeypatch, ctx, run_id, to_status, act):
    """Hold the status row's write until ``act`` has run: another session's
    step that lands after this request saved the run."""
    from seqsetup.routes import runs

    real_audit = runs.audit

    def audit_after_the_other_session(event, **details):
        if (event == "run.status.changed" and details.get("target") == run_id
                and details.get("to_status") == to_status):
            act()
        return real_audit(event, **details)

    monkeypatch.setattr(runs, "audit", audit_after_the_other_session)


class TestALaterLockIsNotUndone:
    """The status row was moved before the edit lock was freed or granted.
    A slow row write then let a newer lock land first, and the older request
    deleted it (Ready) or replaced it (back to Draft) (outside review of
    4f97744, finding 1). The lock is handled first; the row is written even
    when that fails."""

    def test_a_draft_lock_taken_meanwhile_survives_mark_ready(
            self, logged_in_client, fresh_app, monkeypatch):
        from seqsetup.models.user import User, UserRole
        from seqsetup.services import edit_locks

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "later-lock-ready")
        bob = User(username="bob", display_name="Bob", role=UserRole.STANDARD)
        _another_session_acts_while_the_row_is_written(
            monkeypatch, ctx, run_id, "ready",
            lambda: edit_locks.grant(ctx.edit_lock_repo, run_id, bob))

        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200

        holder = ctx.edit_lock_repo.get(run_id)
        assert holder is not None and holder.username == "bob"

    def test_a_take_over_meanwhile_survives_back_to_draft(
            self, logged_in_client, fresh_app, monkeypatch):
        from seqsetup.models.user import User, UserRole
        from seqsetup.services import edit_locks

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "later-lock-draft")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        bob = User(username="bob", display_name="Bob", role=UserRole.STANDARD)
        _another_session_acts_while_the_row_is_written(
            monkeypatch, ctx, run_id, "draft",
            lambda: edit_locks.take_over(ctx.edit_lock_repo, run_id, bob))

        answer = logged_in_client.post(f"/runs/{run_id}/status/draft", headers=ORIGIN)

        assert answer.status_code in (200, 303), answer.text[:300]
        holder = ctx.edit_lock_repo.get(run_id)
        assert holder is not None and holder.username == "bob"


class TestASizeRefusalWhoseAnswerFails:
    """The Ready document is too large once the files are on it: the
    refusal writes its row, then draws its answer. Drawn inside the block
    that names the files on an error, a failure there wrote a second row
    for the same attempt (outside review of 5e657ee, finding 3)."""

    def test_one_attempt_writes_one_row(self, logged_in_client, fresh_app, monkeypatch):
        from seqsetup.routes import runs

        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "left-size")
        monkeypatch.setattr(runs, "_ready_document_size_before_files", lambda *a: 0)
        monkeypatch.setattr(runs, "_ready_document_size", lambda run: 20 * 1024 * 1024)

        def message_fails(size):
            raise RuntimeError("the answer could not be drawn")

        monkeypatch.setattr(runs, "_ready_document_too_big_message", message_fails)
        client = TestClient(logged_in_client.app, base_url="http://testserver",
                            raise_server_exceptions=False, cookies=logged_in_client.cookies)

        answer = mark_ready(client, run_id, ORIGIN)

        assert answer.status_code == 500, answer.text[:300]
        assert _denials(ctx, run_id) == ["ready_document_too_large"]
        assert _unknown_outcomes(ctx, run_id) == []


def test_the_guides_say_what_an_unknown_outcome_is():
    """The audit trail guide names the row and says to read the run's own
    status; it says an unexpected error elsewhere may leave no row."""
    from pathlib import Path

    docs = Path(__file__).resolve().parents[2] / "docs" / "admin-guide"
    guide = " ".join((docs / "audit-trail.rst").read_text(encoding="utf-8").split())
    # The whole phrase: a kit upload's row may also say outcome unknown.
    assert ("``run.status.failed`` with outcome ``unknown`` and reason "
            "``failed_after_export_files_written``") in guide
    assert "An unexpected error" in guide
    rules = " ".join((Path(__file__).resolve().parents[2] / "CLAUDE.md").read_text(
        encoding="utf-8").split())
    assert "``run.status.failed``" in rules or "`run.status.failed`" in rules
