"""Archive is one audit event whichever button, and New Run is audited
(review 2026-10-28, lifecycle).

The dashboard's Archive wrote run.archived and the run page's Archive
(POST /status/archived) run.status.changed, which the audit trail guide lists
for Mark Ready and back to Draft only, so a search for archives found half
of them. Both now write run.archived. Duplicate and a template run were
audited (run.cloned, run.created_from_template); the New Run button wrote no
row. It now writes run.created.
"""

from .conftest import run_version, mark_ready
from .test_export_files_own_records import seed_run

ORIGIN = {"Origin": "http://testserver"}


def _events(db, run_id):
    return [row["event"] for row in db["audit_events"].find({"target": run_id})]


class TestArchiveIsOneEvent:
    """The dashboard's Archive and the run page's Archive."""

    def test_both_buttons_write_run_archived(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        for run_id, url in (("arch-dash", "/runs/{}/archive"),
                            ("arch-page", "/runs/{}/status/archived")):
            seed_run(ctx, run_id)
            assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
            assert logged_in_client.post(url.format(run_id), data={"run_version": run_version(ctx, run_id)},
                                         headers=ORIGIN).status_code == 200
            events = _events(db, run_id)
            assert events.count("run.archived") == 1, (url, events)
            assert events.count("run.status.changed") == 1, (url, events)   # Mark Ready's


class TestNewRunIsAudited:
    def test_the_new_run_button_writes_run_created(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        resp = logged_in_client.post("/runs/new", headers=ORIGIN, follow_redirects=False)
        run_id = resp.headers["location"].split("run_id=")[1]
        rows = list(db["audit_events"].find({"target": run_id}))
        assert [(row["event"], row["actor"]) for row in rows] == [("run.created", "admin-test")]
