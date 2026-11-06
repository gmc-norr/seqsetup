"""Archive and Delete keep the search the dashboard shows.

The search box sits outside the part of the dashboard an action swaps, and
Archive and Delete answered with a status tab: a box still reading the query
sat above "No ready runs", although search covers every status and the run
was still there under Archived (outside review 2026-11-06, finding 5). The
routes answer the search again when sent a query, the tab otherwise; the
page itself no longer swaps their answer, and has the box ask again once one
succeeds (outside review of ff4ab48, TestTheListFollowsTheBox).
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


class TestTheButtonsHaveTheBoxAskAgain:
    """In search results as on the tabs, Archive and Delete swap no answer:
    once one succeeds the box asks again for what it shows (app.js). They
    sent the box at first; the answer is no longer swapped."""

    @pytest.mark.parametrize("page", ["/dashboard/search?q=Findme", "/dashboard/tab/draft",
                                      "/dashboard/tab/ready"])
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
    """A search typed while Archive was on its way: both answers replaced
    #dashboard, and whichever landed second landed on the #dashboard the first
    had removed, so the box could read the new query above the old query's
    runs (outside review of a1bc4f6, finding 1). Only the reads replace
    #dashboard now -- the search box and the tabs -- and they take turns
    through #dashboard-area, which no answer replaces: the newest calls off
    the one on its way. Each sends the box and the tab it shows. Archive and
    Delete take no turn and swap nothing, so a click is never dropped and a
    No to their question touches nothing (outside review of ff4ab48, findings
    1 and 2); once one succeeds, the box asks again (app.js)."""

    def _asks(self, client, ctx):
        _make_run(ctx, "A draft")
        _make_run(ctx, "A ready run", RunStatus.READY, samples=1)
        _make_run(ctx, "An archived run", RunStatus.ARCHIVED, samples=1)
        pages = [client.get("/").text]
        pages += [client.get(f"/dashboard/tab/{tab}").text for tab in ("ready", "archived")]
        return pages, [tag for text in pages
                       for tag in re.findall(r"<(?:input|button)\b[^>]*hx-(?:get|post|delete)=[^>]*>", text)]

    def test_the_reads_take_turns_and_send_what_the_page_shows(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        pages, asks = self._asks(logged_in_client, ctx)
        reads = [tag for tag in asks if 'hx-target="#dashboard"' in tag]

        (search,) = {tag for tag in reads if 'id="dashboard-search"' in tag}
        assert 'hx-sync="#dashboard-area:replace"' in search
        assert 'hx-trigger="input changed delay:300ms, search, refresh"' in search
        assert 'hx-include="#dashboard-tab"' in search
        tabs = [tag for tag in reads if tag != search]
        assert len(tabs) == 9
        for tag in tabs:
            assert 'hx-get="/dashboard/tab/' in tag, tag
            assert 'hx-sync="#dashboard-area:replace"' in tag, tag
            assert 'hx-include="#dashboard-search"' in tag, tag
        assert pages[0].count('<div id="dashboard-area">') == 1
        assert pages[0].index('<div id="dashboard-area">') < pages[0].index('id="dashboard-search"')
        for page, tab in zip(pages, ("draft", "ready", "archived")):
            assert page.count(f'<input type="hidden" id="dashboard-tab" name="tab" value="{tab}">') == 1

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
        assert 'value="ready"' in ready.text
        assert 'value="draft"' in bogus.text and "Plain" not in bogus.text
        assert SEARCH in plain.text and "Plain" in plain.text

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
