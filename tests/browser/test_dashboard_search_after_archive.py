"""Archiving a search result keeps the search: the box and the list below it
show the same thing (outside review 2026-11-06, finding 5). The answer was
the Ready tab, so a box reading the query sat above "No ready runs"."""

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
