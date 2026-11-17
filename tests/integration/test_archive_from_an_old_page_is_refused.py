"""Archive is refused from a page that showed another version of the run
(review 2026-10-28, lifecycle).

Archive cannot be undone. Neither Archive button sent anything about the run
the page showed, so a page loaded before the run was sent back to Draft,
changed and marked Ready again archived the new version, which its user had
never seen. Both now send the version their page showed (run_version); the
routes refuse another (409, reload) and a request that sends none (400),
and archive nothing.
"""

import re

import pytest

from .conftest import mark_ready, stored_export
from .test_export_files_own_records import ORIGIN, seed_run

ROUTES = ["/runs/{}/status/archived", "/runs/{}/archive"]


def _ready_again_after_a_change(client, ctx, run_id):
    assert client.post(f"/runs/{run_id}/status/draft", headers=ORIGIN).status_code == 200
    assert client.post(f"/runs/{run_id}/name", data={"run_name": "Changed"},
                       headers=ORIGIN).status_code == 200
    assert mark_ready(client, run_id, ORIGIN).status_code == 200


class TestEachPageSendsTheVersionItShowed:
    def test_the_run_pages_archive_form(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "page-sends")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        page = logged_in_client.get(f"/runs/{run_id}").text
        form = re.search(r'<form hx-post="/runs/[^"]+/status/archived"[^>]*>(.*?)</form>', page, re.S)
        sent = dict(re.findall(r'name="([^"]+)"\s+value="([^"]*)"', form.group(1)))
        assert sent == {"run_version": ctx.run_repo.get_by_id(run_id).updated_at.isoformat()}

    def test_the_dashboards_archive_button(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "dash-sends")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        page = logged_in_client.get("/dashboard/search?tab=ready").text
        button = re.search(rf'<button[^>]*hx-post="/runs/{run_id}/archive"[^>]*>', page).group(0)
        version = ctx.run_repo.get_by_id(run_id).updated_at.isoformat()
        assert f"hx-vals='{{\"run_version\": \"{version}\"}}'" in button


@pytest.mark.parametrize("route", ROUTES)
class TestTheRoutesRefuse:
    def test_a_version_the_run_no_longer_has(self, logged_in_client, fresh_app, route):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "stale-archive")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        shown = ctx.run_repo.get_by_id(run_id).updated_at.isoformat()
        shown_v2 = stored_export(ctx, run_id, "samplesheet_v2")
        _ready_again_after_a_change(logged_in_client, ctx, run_id)
        assert stored_export(ctx, run_id, "samplesheet_v2") != shown_v2
        answer = logged_in_client.post(route.format(run_id), data={"run_version": shown},
                                       headers=ORIGIN)
        assert answer.status_code == 409
        assert "it was not archived" in answer.text
        assert ctx.run_repo.get_by_id(run_id).status.value == "ready"

    def test_no_version(self, logged_in_client, fresh_app, route):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "no-version")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        answer = logged_in_client.post(route.format(run_id), headers=ORIGIN)
        assert answer.status_code == 400
        assert ctx.run_repo.get_by_id(run_id).status.value == "ready"

    def test_the_version_the_run_has_archives(self, logged_in_client, fresh_app, route):
        _app, ctx, _db = fresh_app
        run_id = seed_run(ctx, "current")
        assert mark_ready(logged_in_client, run_id, ORIGIN).status_code == 200
        version = ctx.run_repo.get_by_id(run_id).updated_at.isoformat()
        answer = logged_in_client.post(route.format(run_id), data={"run_version": version},
                                       headers=ORIGIN)
        assert answer.status_code == 200
        assert ctx.run_repo.get_by_id(run_id).status.value == "archived"
