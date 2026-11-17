"""A run whose Ready document will not fit writes no file records (review
2026-10-28, lifecycle).

Every export file is measured before any is written, so a file that cannot
be stored leaves nothing. The run document itself was measured only inside
saving_run, after all five files were inserted, so each Mark Ready of a run
whose Ready document would not fit left five more records in a collection
that is never pruned. It is now measured first, with the manifest it would
carry, and refused before anything is written.
"""

from seqsetup.routes import runs as runs_module

from .conftest import mark_ready
from .test_export_files_own_records import ORIGIN, records, seed_run


class TestTheDocumentIsMeasuredFirst:
    def test_nothing_is_written_for_a_document_that_will_not_fit(
            self, logged_in_client, fresh_app, monkeypatch):
        _app, ctx, db = fresh_app
        run_id = seed_run(ctx, "doc-too-big")
        # A limit this one-sample run's Ready document is just over.
        monkeypatch.setattr(runs_module, "_MAX_RUN_DOCUMENT", runs_module._RUN_DOCUMENT_MARGIN + 200)
        answer = mark_ready(logged_in_client, run_id, ORIGIN)
        assert "too large to store" in answer.text
        assert ctx.run_repo.get_by_id(run_id).status.value == "draft"
        assert records(ctx, run_id) == []
        (row,) = list(db["audit_events"].find({"target": run_id, "event": "run.status.denied",
                                                "details.reason": "ready_document_too_large"}))
        assert "export_files" not in row["details"]

    def test_a_document_that_fits_is_marked_ready(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "doc-fits")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        assert ctx.run_repo.get_by_id(run_id).status.value == "ready"
