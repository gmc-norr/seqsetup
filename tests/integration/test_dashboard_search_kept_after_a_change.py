"""Archive and Delete keep the search the dashboard shows.

The search box sits outside the part of the dashboard an action swaps, and
Archive and Delete answered with a status tab: a box still reading the query
sat above "No ready runs", although search covers every status and the run
was still there under Archived (outside review 2026-11-06, finding 5). The
routes answer the search again when sent a query, the tab otherwise; the
page itself no longer swaps their answer, and has the box ask again once one
succeeds -- the box being the one sender of the list's request
(TestTheListFollowsTheBox; outside reviews of ff4ab48 and ea526e1).
"""

from .conftest import run_version
import re

import pytest

from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import RunStatus

HX = {"Origin": "http://testserver", "HX-Request": "true"}
SEARCH = "in Draft, Ready or Archived. Clear the search to see the tabs again."


def _active_tab(html):
    """The tab the fragment draws as the current one: its button carries
    the "border-primary" class (dashboard.html)."""
    (tab,) = [tag for tag in re.findall(r"<button\b[^>]*data-dashboard-tab=[^>]*>", html)
              if "border-primary" in tag]
    return re.search(r'data-dashboard-tab="(\w+)"', tab).group(1)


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

        resp = logged_in_client.post(f"/runs/{run_id}/archive",
                                     data={"q": "Findme", **{"run_version": run_version(ctx, run_id)}}, headers=HX)

        assert resp.status_code == 200
        assert ctx.run_repo.get_by_id(run_id).status == RunStatus.ARCHIVED
        assert SEARCH in resp.text
        assert "&ldquo;Findme&rdquo;" in resp.text
        assert f'id="run-item-{run_id}"' in resp.text

    @pytest.mark.parametrize("data", [{}, {"q": ""}, {"q": "   "}])
    def test_with_no_search_the_answer_is_the_tab(self, logged_in_client, fresh_app, data):
        _app, ctx, _db = fresh_app
        run_id = _make_run(ctx, "Plain", RunStatus.READY, samples=1)

        resp = logged_in_client.post(f"/runs/{run_id}/archive",
                                     data={**data, **{"run_version": run_version(ctx, run_id)}}, headers=HX)

        assert resp.status_code == 200
        assert SEARCH not in resp.text
        assert _active_tab(resp.text) == "ready"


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
        assert _active_tab(resp.text) == "draft"


class TestTheButtonsHaveTheBoxAskAgain:
    """In search results as on the tabs, Archive and Delete swap no answer:
    once one succeeds the box asks again for what it shows (app.js). They
    sent the box at first; the answer is no longer swapped."""

    @pytest.mark.parametrize("page", ["/dashboard/search?q=Findme", "/dashboard/search?tab=draft",
                                      "/dashboard/search?tab=ready"])
    def test_archive_and_delete_have_the_box_ask_again(self, logged_in_client, fresh_app, page):
        _app, ctx, _db = fresh_app
        ready = _make_run(ctx, "Findme ready", RunStatus.READY, samples=1)
        draft = _make_run(ctx, "Findme draft")

        html = logged_in_client.get(page, headers=HX).text

        buttons = [b for b in html.split("<button")
                   if f'hx-post="/runs/{ready}/archive"' in b or f'hx-delete="/runs/{draft}"' in b]
        assert buttons
        assert all("data-refreshes-dashboard" in b and 'hx-swap="none"' in b for b in buttons)


class TestTheListFollowsTheBox:
    """One memory of what the list should show -- the search box and the
    hidden #dashboard-tab, the tab the person asked for last -- outside the
    part that is redrawn, and one sender of the list's request: the box.
    Typing, a tab click (app.js sets the memory and triggers the box) and a
    finished Archive or Delete (app.js triggers the box) only update the
    memory and ask for a redraw, and the newest ask calls off the one on its
    way. Before, four elements each sent their own request and the tab was
    remembered inside the redrawn part, so a refresh after a change sent the
    tab last drawn and called off a newer tab click (outside reviews of
    a1bc4f6, ff4ab48 and ea526e1, 2026-11-06). Archive and Delete swap
    nothing, so a click is never dropped and a No touches nothing
    (tests/browser/test_dashboard_view_contract.py holds every order)."""

    def _asks(self, client, ctx):
        _make_run(ctx, "A draft")
        _make_run(ctx, "A ready run", RunStatus.READY, samples=1)
        _make_run(ctx, "An archived run", RunStatus.ARCHIVED, samples=1)
        pages = [client.get("/").text]
        pages += [client.get("/dashboard/search", params={"tab": tab}, headers=HX).text
                  for tab in ("ready", "archived")]
        return pages, [tag for text in pages
                       for tag in re.findall(r"<(?:input|button)\b[^>]*hx-(?:get|post|delete)=[^>]*>", text)]

    def test_the_box_is_the_one_sender_and_the_memory_sits_outside_the_redraw(
            self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        pages, asks = self._asks(logged_in_client, ctx)
        reads = [tag for tag in asks if "hx-get=" in tag]

        (search,) = reads
        assert 'id="dashboard-search"' in search
        assert 'hx-get="/dashboard/search"' in search
        assert 'hx-sync="this:replace"' in search
        assert 'hx-trigger="input changed delay:300ms, search, refresh"' in search
        assert 'hx-include="#dashboard-tab"' in search
        assert 'hx-target="#dashboard"' in search
        page = pages[0]
        memory = '<input type="hidden" id="dashboard-tab" name="tab" value="draft">'
        assert page.count(memory) == 1
        assert page.index(memory) < page.index('id="dashboard-search"') < page.index('<div id="dashboard"')
        for fragment in pages[1:]:
            assert 'id="dashboard-tab"' not in fragment
            assert 'id="dashboard-search"' not in fragment
        tabs = [tag for text in pages for tag in re.findall(r"<button\b[^>]*data-dashboard-tab=[^>]*>", text)]
        assert len(tabs) == 9
        for tag in tabs:
            assert "hx-" not in tag, tag
            assert 'type="button"' in tag, tag

    def test_the_box_is_on_the_page_hidden_while_there_is_no_readable_run(self, logged_in_client, fresh_app):
        _app, _ctx, _db = fresh_app
        html = logged_in_client.get("/").text
        assert 'id="dashboard-search"' in html
        assert '<div class="dashboard-search" hidden>' in html
        assert 'id="dashboard-tab"' in html

    def test_the_tab_route_the_tabs_once_asked_is_gone(self, logged_in_client, fresh_app):
        """No page asks it, so it is no second way to draw the list."""
        assert logged_in_client.get("/dashboard/tab/ready", headers=HX).status_code == 404

    def test_archive_and_delete_take_no_turn_and_swap_nothing(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _pages, asks = self._asks(logged_in_client, ctx)
        changes = [tag for tag in asks if "hx-post=" in tag or "hx-delete=" in tag]

        assert {re.search(r"hx-(post|delete)=", t).group(1) for t in changes} == {"post", "delete"}
        for tag in changes:
            assert "hx-sync" not in tag, tag
            assert "hx-target" not in tag, tag
            assert 'hx-swap="none"' in tag, tag
            assert "data-refreshes-dashboard" in tag, tag
            assert "hx-confirm=" in tag, tag

    def test_the_search_with_no_query_answers_the_tab_it_is_sent(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _make_run(ctx, "Plain", RunStatus.READY, samples=1)

        ready = logged_in_client.get("/dashboard/search", params={"q": "", "tab": "ready"}, headers=HX)
        bogus = logged_in_client.get("/dashboard/search", params={"q": "", "tab": "nope"}, headers=HX)
        plain = logged_in_client.get("/dashboard/search", params={"q": "Plain", "tab": "draft"}, headers=HX)

        assert ready.status_code == bogus.status_code == plain.status_code == 200
        assert SEARCH not in ready.text and "Plain" in ready.text
        assert _active_tab(ready.text) == "ready"
        assert _active_tab(bogus.text) == "draft" and "Plain" not in bogus.text
        assert SEARCH in plain.text and "Plain" in plain.text

    def test_a_tab_asked_with_a_search_answers_the_search(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        run_id = _make_run(ctx, "Findme", RunStatus.READY, samples=1)

        resp = logged_in_client.get("/dashboard/search", params={"q": "Findme", "tab": "draft"}, headers=HX)

        assert resp.status_code == 200
        assert SEARCH in resp.text
        assert f'id="run-item-{run_id}"' in resp.text

    @pytest.mark.parametrize("params", [{}, {"q": ""}, {"q": "  "}])
    def test_a_tab_asked_with_no_search_is_the_tab(self, logged_in_client, fresh_app, params):
        _app, ctx, _db = fresh_app
        _make_run(ctx, "Plain", RunStatus.READY, samples=1)

        resp = logged_in_client.get("/dashboard/search", params={"tab": "ready", **params}, headers=HX)

        assert resp.status_code == 200
        assert SEARCH not in resp.text
        assert "Plain" in resp.text
