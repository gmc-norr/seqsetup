"""Archive and Delete keep the search the dashboard shows.

The search box sits outside the part of the dashboard an action swaps, and
Archive and Delete answered with a status tab: a box still reading the query
sat above "No ready runs", although search covers every status and the run
was still there under Archived (outside review 2026-11-06, finding 5). Each
button now sends the box's query, and the answer is that search again; with
no query it is the tab, as before.
"""

import pytest

from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import RunStatus

HX = {"Origin": "http://testserver", "HX-Request": "true"}
SEARCH = "in Draft, Ready or Archived. Clear the search to see the tabs again."


def _make_run(ctx, name, status=RunStatus.DRAFT, samples=0):
    run = ctx.run_repo.get_by_id(ctx.run_repo.create_run("tester").id)
    run.run_name = name
    for i in range(samples):
        run.add_sample(Sample(sample_id=f"{name}-S{i}"))
    run.status = status
    ctx.run_repo.save(run)
    return run.id


class TestArchive:

    def test_with_a_search_the_answer_is_that_search(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        run_id = _make_run(ctx, "Findme", RunStatus.READY, samples=1)

        resp = logged_in_client.post(f"/runs/{run_id}/archive", data={"q": "Findme"}, headers=HX)

        assert resp.status_code == 200
        assert ctx.run_repo.get_by_id(run_id).status == RunStatus.ARCHIVED
        assert SEARCH in resp.text
        assert "&ldquo;Findme&rdquo;" in resp.text
        assert f'id="run-item-{run_id}"' in resp.text

    @pytest.mark.parametrize("data", [{}, {"q": ""}, {"q": "   "}])
    def test_with_no_search_the_answer_is_the_tab(self, logged_in_client, fresh_app, data):
        _app, ctx, _db = fresh_app
        run_id = _make_run(ctx, "Plain", RunStatus.READY, samples=1)

        resp = logged_in_client.post(f"/runs/{run_id}/archive", data=data, headers=HX)

        assert resp.status_code == 200
        assert SEARCH not in resp.text
        assert 'hx-get="/dashboard/tab/ready"' in resp.text


class TestDelete:

    def test_with_a_search_the_answer_is_that_search(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        run_id = _make_run(ctx, "Findme")
        kept = _make_run(ctx, "Findme too")

        resp = logged_in_client.delete(f"/runs/{run_id}", params={"q": "Findme"}, headers=HX)

        assert resp.status_code == 200
        assert ctx.run_repo.get_by_id(run_id) is None
        assert SEARCH in resp.text
        assert f'id="run-item-{run_id}"' not in resp.text
        assert f'id="run-item-{kept}"' in resp.text

    def test_with_no_search_the_answer_is_the_tab(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        run_id = _make_run(ctx, "Plain")
        _make_run(ctx, "Another")

        resp = logged_in_client.delete(f"/runs/{run_id}", headers=HX)

        assert resp.status_code == 200
        assert SEARCH not in resp.text
        assert 'hx-get="/dashboard/tab/draft"' in resp.text


class TestTheButtonsSendTheSearch:

    @pytest.mark.parametrize("page", ["/dashboard/search?q=Findme", "/dashboard/tab/draft",
                                      "/dashboard/tab/ready"])
    def test_archive_and_delete_send_the_box(self, logged_in_client, fresh_app, page):
        _app, ctx, _db = fresh_app
        ready = _make_run(ctx, "Findme ready", RunStatus.READY, samples=1)
        draft = _make_run(ctx, "Findme draft")

        html = logged_in_client.get(page, headers=HX).text

        buttons = [b for b in html.split("<button")
                   if f'hx-post="/runs/{ready}/archive"' in b or f'hx-delete="/runs/{draft}"' in b]
        assert buttons
        assert all('hx-include="#dashboard-search"' in b for b in buttons)
