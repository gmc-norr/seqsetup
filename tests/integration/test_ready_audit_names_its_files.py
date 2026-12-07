"""The Mark Ready audit row names the files the run served (review
2026-10-28, lifecycle).

Return to Draft clears the run's manifest (by decision) and the file records
stay, so afterwards nothing permanent said which of them the run served while
it was Ready: the sheet a sequencer fetched could not be told from a failed
attempt's leftovers. The run.status.changed row of a Mark Ready now names
each file it made Ready, by record id and SHA-256; an audit row is never
changed.
"""

import json

from seqsetup.models.sequencing_run import EXPORT_KINDS

from .conftest import mark_ready
from .test_export_files_own_records import ORIGIN, records, seed_run


def _everything_permanent(db, run_id) -> str:
    """Every audit row, history entry and the run document, as one text."""
    rows = list(db["audit_events"].find({"target": run_id}))
    history = list(db["run_history"].find({"run_id": run_id}))
    run_doc = db["runs"].find_one({"_id": run_id})
    return json.dumps([rows, history, run_doc], default=str)


class TestTheFilesARunServedStayNamed:
    """Mark Ready, Return to Draft, a change, Mark Ready again."""

    def test_the_first_ready_sheet_is_still_named_after_return_to_draft_and_ready_again(
            self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        run_id = seed_run(ctx, "traceable")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        first = dict(ctx.run_repo.get_by_id(run_id).exports)
        first_v2 = first["samplesheet_v2"]

        # Any user may send it back; it is changed (here only its name, so
        # the sheet's RunName differs) and marked Ready again.
        assert logged_in_client.post(f"/runs/{run_id}/status/draft",
                                     headers=ORIGIN).status_code == 200
        assert logged_in_client.post(f"/runs/{run_id}/name", data={"run_name": "Renamed"},
                                     headers=ORIGIN).status_code == 200
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        second_v2 = ctx.run_repo.get_by_id(run_id).exports["samplesheet_v2"]
        assert second_v2["sha256"] != first_v2["sha256"], "the two sheets are the same"

        # The first Ready's records are still in the collection...
        assert ctx.run_export_repo.get(first_v2["id"]) is not None
        assert len(records(ctx, run_id)) == 2 * len(EXPORT_KINDS)

        # ...but is anything permanent still saying they were the Ready ones?
        text = _everything_permanent(db, run_id)
        assert first_v2["id"] in text or first_v2["sha256"] in text, (
            "after Return to Draft no audit row, history entry or run field names "
            "the Sample Sheet the run served while it was Ready "
            f"(record {first_v2['id']}, sha256 {first_v2['sha256'][:12]}...)"
        )

    def test_the_ready_audit_row_names_the_files_it_made_ready(
            self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        run_id = seed_run(ctx, "ready-row")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        manifest = dict(ctx.run_repo.get_by_id(run_id).exports)

        rows = list(db["audit_events"].find({"target": run_id,
                                              "event": "run.status.changed"}))
        assert rows, "no run.status.changed row"
        details = json.dumps(rows[-1].get("details"), default=str)
        assert manifest["samplesheet_v2"]["id"] in details, (
            f"the run.status.changed row for Ready names no file: {details[:300]}")
        assert json.loads(json.dumps(rows[-1]["details"]["exports"])) == {
            kind: {"id": entry["id"], "sha256": entry["sha256"]}
            for kind, entry in manifest.items()}
