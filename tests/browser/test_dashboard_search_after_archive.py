"""Archiving a search result keeps the search: the box and the list below it
show the same thing (outside review 2026-11-06, finding 5). The answer was
the Ready tab, so a box reading the query sat above "No ready runs"."""

import re

import pytest
from playwright.sync_api import expect

from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import RunStatus

NAME = "Kept search run"


@pytest.fixture
def ready_run(app_ctx):
    run = app_ctx.run_repo.get_by_id(app_ctx.run_repo.create_run("browser-admin").id)
    run.run_name = NAME
    run.add_sample(Sample(sample_id="KEPT-1", lanes=[1]))
    run.status = RunStatus.READY
    app_ctx.run_repo.save(run)
    yield run.id
    app_ctx.run_repo.collection.delete_one({"_id": run.id})


@pytest.mark.browser
def test_archiving_a_search_result_keeps_the_search(logged_in_page, base_url, app_ctx, ready_run):
    page = logged_in_page
    page.goto(f"{base_url}/")
    page.wait_for_load_state("networkidle")
    with page.expect_response(lambda r: "/dashboard/search" in r.url and r.status == 200):
        page.fill("#dashboard-search", NAME)
    row = page.locator(f"#run-item-{ready_run}")
    expect(row).to_be_visible()

    page.on("dialog", lambda d: d.accept())
    with page.expect_response(lambda r: r.url.endswith("/archive") and r.status == 200):
        row.get_by_role("button", name="Archive").click()

    assert app_ctx.run_repo.get_by_id(ready_run).status == RunStatus.ARCHIVED
    expect(page.locator("#dashboard-search")).to_have_value(NAME)
    expect(page.locator("#dashboard")).to_contain_text("in Draft, Ready or Archived")
    expect(page.locator(f"#run-item-{ready_run}")).to_contain_text("Archived", ignore_case=True)


# Outside review of a1bc4f6, finding 1: a search typed while Archive was on
# its way. Both answers replaced the #dashboard there was when each was
# sent, so whichever came second landed on one the first had removed. With
# Archive's first, the box read the new query above the old query's runs
# (the second test); with the search's first, the list happened to agree
# (the first test, which passed before the fix too and is kept as a guard).

OLD = "SEARCHOLD run"
NEW = "SEARCHNEW run"
SEARCH_URL = re.compile(r"/dashboard/search\?")
ARCHIVE_URL = re.compile(r"/archive$")


@pytest.fixture
def old_and_new(app_ctx):
    ids = {}
    for key, name in (("old", OLD), ("new", NEW)):
        run = app_ctx.run_repo.get_by_id(app_ctx.run_repo.create_run("browser-admin").id)
        run.run_name = name
        run.add_sample(Sample(sample_id=f"{key.upper()}-1", lanes=[1]))
        run.status = RunStatus.READY
        app_ctx.run_repo.save(run)
        ids[key] = run.id
    yield ids
    for run_id in ids.values():
        app_ctx.run_repo.collection.delete_one({"_id": run_id})


def _hold(page, url):
    held = []
    page.route(url, lambda route: held.append(route))
    return held


def _until_held(page, held, what):
    for _ in range(100):
        if held:
            return
        page.wait_for_timeout(50)
    raise AssertionError(f"{what} was not sent")


def _archive_old_then_type_new(page, base_url, runs):
    page.goto(f"{base_url}/")
    page.wait_for_load_state("networkidle")
    with page.expect_response(lambda r: "/dashboard/search" in r.url and r.status == 200):
        page.fill("#dashboard-search", OLD)
    page.on("dialog", lambda d: d.accept())
    archive = _hold(page, ARCHIVE_URL)
    page.locator(f"#run-item-{runs['old']}").get_by_role("button", name="Archive").click()
    _until_held(page, archive, "Archive")
    return archive


def _shows_the_new_search(page, app_ctx, runs):
    expect(page.locator("#dashboard-search")).to_have_value(NEW)
    expect(page.locator("#dashboard")).to_contain_text(f"“{NEW}”")
    expect(page.locator(f"#run-item-{runs['new']}")).to_be_visible()
    expect(page.locator(f"#run-item-{runs['old']}")).to_have_count(0)
    assert app_ctx.run_repo.get_by_id(runs["old"]).status == RunStatus.ARCHIVED


@pytest.mark.browser
def test_a_search_typed_while_archive_is_on_its_way_answered_first(
        logged_in_page, base_url, app_ctx, old_and_new):
    page = logged_in_page
    archive = _archive_old_then_type_new(page, base_url, old_and_new)
    try:
        page.fill("#dashboard-search", NEW)
        page.wait_for_timeout(800)
        archive[0].continue_()
    finally:
        page.unroute(ARCHIVE_URL)

    _shows_the_new_search(page, app_ctx, old_and_new)


@pytest.mark.browser
def test_a_search_typed_while_archive_is_on_its_way_answered_last(
        logged_in_page, base_url, app_ctx, old_and_new):
    page = logged_in_page
    archive = _archive_old_then_type_new(page, base_url, old_and_new)
    search = _hold(page, SEARCH_URL)
    try:
        page.fill("#dashboard-search", NEW)
        page.wait_for_timeout(800)
        archive[0].continue_()
        _until_held(page, search, "The search")
        page.wait_for_timeout(300)
        search[-1].continue_()
    finally:
        page.unroute(ARCHIVE_URL)
        page.unroute(SEARCH_URL)

    _shows_the_new_search(page, app_ctx, old_and_new)


# Outside review of ff4ab48: Archive and Delete took turns with the reads
# ("replace" through #dashboard-area). Calling off a search started the next
# one waiting, so the click itself waited, and was dropped when that search's
# answer removed its button (finding 1); and htmx calls off the answer on its
# way before it asks its question, so saying No to a second Archive lost the
# first one's answer (finding 2). They take no turn now and swap nothing:
# once one succeeds, the search box asks again for what it shows.

ALPHA = "QUEUE1 Alpha"
BETA = "QUEUE2 Beta"


@pytest.fixture
def alpha_and_beta(app_ctx):
    ids = {}
    for key, name in (("alpha", ALPHA), ("beta", BETA)):
        run = app_ctx.run_repo.get_by_id(app_ctx.run_repo.create_run("browser-admin").id)
        run.run_name = name
        run.add_sample(Sample(sample_id=f"{key.upper()}-1", lanes=[1]))
        run.status = RunStatus.READY
        app_ctx.run_repo.save(run)
        ids[key] = run.id
    yield ids
    for run_id in ids.values():
        app_ctx.run_repo.collection.delete_one({"_id": run_id})


def _on_the_ready_tab(page, base_url):
    page.goto(f"{base_url}/")
    page.wait_for_load_state("networkidle")
    with page.expect_response(lambda r: "/dashboard/tab/ready" in r.url and r.status == 200):
        page.locator('#dashboard button[hx-get="/dashboard/tab/ready"]').click()


def _until(page, done, what):
    for _ in range(100):
        if done():
            return
        page.wait_for_timeout(50)
    raise AssertionError(f"{what} did not happen")


@pytest.mark.browser
def test_archive_clicked_while_a_search_waits_is_sent(logged_in_page, base_url, app_ctx, alpha_and_beta):
    page = logged_in_page
    _on_the_ready_tab(page, base_url)
    alpha = page.locator(f"#run-item-{alpha_and_beta['alpha']}")
    expect(alpha).to_be_visible()

    holding, held = [True], []

    def hold(route):
        if holding[0]:
            held.append(route)
        else:
            route.continue_()

    page.route(SEARCH_URL, hold)
    page.on("dialog", lambda d: d.accept())
    try:
        page.fill("#dashboard-search", "QUEUE1")
        _until(page, lambda: held, "The first search")
        page.fill("#dashboard-search", "QUEUE2")
        page.wait_for_timeout(600)
        with page.expect_response(lambda r: bool(ARCHIVE_URL.search(r.url)), timeout=5000) as archive:
            alpha.get_by_role("button", name="Archive").click()
        assert archive.value.status == 200
        holding[0] = False
        for route in held:
            try:
                route.continue_()
            except Exception:
                pass  # called off by a newer search
    finally:
        page.unroute(SEARCH_URL)

    assert app_ctx.run_repo.get_by_id(alpha_and_beta["alpha"]).status == RunStatus.ARCHIVED
    expect(page.locator("#dashboard")).to_contain_text("“QUEUE2”")
    expect(page.locator(f"#run-item-{alpha_and_beta['beta']}")).to_be_visible()
    expect(alpha).to_have_count(0)


@pytest.mark.browser
def test_saying_no_to_a_second_archive_leaves_the_first_answer(
        logged_in_page, base_url, app_ctx, alpha_and_beta):
    page = logged_in_page
    _on_the_ready_tab(page, base_url)
    alpha = page.locator(f"#run-item-{alpha_and_beta['alpha']}")
    beta = page.locator(f"#run-item-{alpha_and_beta['beta']}")

    first = []
    page.route(ARCHIVE_URL, lambda route: first.append((route, route.fetch())))
    answers = iter([True, False])
    page.on("dialog", lambda d: d.accept() if next(answers) else d.dismiss())
    try:
        alpha.get_by_role("button", name="Archive").click()
        _until(page, lambda: first, "Alpha's Archive")
        assert app_ctx.run_repo.get_by_id(alpha_and_beta["alpha"]).status == RunStatus.ARCHIVED
        beta.get_by_role("button", name="Archive").click()
        page.wait_for_timeout(300)
        route, answer = first[0]
        route.fulfill(response=answer)
    finally:
        page.unroute(ARCHIVE_URL)

    expect(alpha).to_have_count(0)
    expect(beta.get_by_role("button", name="Archive")).to_be_visible()
    assert len(first) == 1
    assert app_ctx.run_repo.get_by_id(alpha_and_beta["beta"]).status == RunStatus.READY
