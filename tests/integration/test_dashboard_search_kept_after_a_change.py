"""Archive and Delete keep the search the dashboard shows.

The search box sits outside the part of the dashboard an action swaps, and
Archive and Delete answered with a status tab: a box still reading the query
sat above "No ready runs", although search covers every status and the run
was still there under Archived (outside review 2026-11-06, finding 5). Each
button now sends the box's query, and the answer is that search again; with
no query it is the tab, as before.
"""

import re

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


class TestTheListFollowsTheBox:
    """A search typed while Archive was on its way: both answers replaced
    #dashboard, and whichever landed second showed the old query's runs under
    the new query, or landed on the #dashboard the first had removed (outside
    review of a1bc4f6, finding 1). Every ask that replaces #dashboard now takes
    its turn through #dashboard-area, which no answer replaces: a search waits
    for the answer on its way, and only the newest one waiting is sent; a
    click is sent at once and calls off the answer on its way. Each one sends
    the box, so whichever lands last shows what the box says."""

    def test_every_ask_that_replaces_the_list_takes_its_turn(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _make_run(ctx, "A draft")
        _make_run(ctx, "A ready run", RunStatus.READY, samples=1)
        _make_run(ctx, "An archived run", RunStatus.ARCHIVED, samples=1)

        pages = [logged_in_client.get("/").text]
        pages += [logged_in_client.get(f"/dashboard/tab/{tab}").text for tab in ("ready", "archived")]
        asks = [tag for text in pages
                for tag in re.findall(r"<(?:input|button)\b[^>]*hx-target=\"#dashboard\"[^>]*>", text)]

        (search,) = {tag for tag in asks if 'id="dashboard-search"' in tag}
        assert 'hx-sync="#dashboard-area:queue last"' in search
        clicks = [tag for tag in asks if tag != search]
        assert {re.search(r'hx-(get|post|delete)="([^"]+)"', t).group(1) for t in clicks} == {
            "get", "post", "delete"}
        for tag in clicks:
            assert 'hx-sync="#dashboard-area:replace"' in tag, tag
            assert 'hx-include="#dashboard-search"' in tag, tag
        assert pages[0].count('<div id="dashboard-area">') == 1
        assert pages[0].index('<div id="dashboard-area">') < pages[0].index('id="dashboard-search"')

    def test_a_tab_asked_with_a_search_answers_the_search(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        run_id = _make_run(ctx, "Findme", RunStatus.READY, samples=1)

        resp = logged_in_client.get("/dashboard/tab/draft", params={"q": "Findme"}, headers=HX)

        assert resp.status_code == 200
        assert SEARCH in resp.text
        assert f'id="run-item-{run_id}"' in resp.text

    @pytest.mark.parametrize("params", [{}, {"q": ""}, {"q": "  "}])
    def test_a_tab_asked_with_no_search_is_the_tab(self, logged_in_client, fresh_app, params):
        _app, ctx, _db = fresh_app
        _make_run(ctx, "Plain", RunStatus.READY, samples=1)

        resp = logged_in_client.get("/dashboard/tab/ready", params=params, headers=HX)

        assert resp.status_code == 200
        assert SEARCH not in resp.text
        assert "Plain" in resp.text
