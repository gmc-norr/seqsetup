"""Continue / Back to Run stays on the setup page while a control shows a
setting the run does not hold.

Each setup control saves on its own when it is changed. A save that was lost
on the way, or refused (a reagent kit while an Override Cycles is typed by
hand), left the new pick on the page, and Continue went on to the run with
the old setting stored and an empty error banner: the sheet took a setting
the page no longer showed (outside review 2026-11-06, finding 1).
"""

import pytest
from playwright.sync_api import expect

NOVASEQ_6000 = "NovaSeq 6000"
BOXES = ("#instrument_platform", "#flowcell-select", "#reagent-kit-select", "#i5_workflow",
         "#run_name", "#run_description", "#read1_cycles", "#read2_cycles",
         "#index1_cycles", "#index2_cycles")


@pytest.fixture
def created_runs(app_ctx):
    ids = []
    yield ids
    for run_id in ids:
        app_ctx.run_repo.collection.delete_one({"_id": run_id})


def _new_run(page, created_runs):
    page.click("button.sidebar-btn")
    page.wait_for_url("**/runs/new/step/1?new=1&run_id=*")
    page.wait_for_load_state("networkidle")
    run_id = page.url.split("run_id=", 1)[1]
    created_runs.append(run_id)
    return run_id


def _settled(page, path, act, status=200):
    """Act, check the answer, and wait until htmx has settled its swaps (as
    in test_setup_chain.py)."""
    page.evaluate("""() => {
        window.__settled = false;
        document.body.addEventListener('htmx:afterSettle',
            () => { window.__settled = true; }, {once: true});
    }""")
    with page.expect_response(lambda r: r.url.endswith(path)) as answer:
        act()
    assert answer.value.status == status, answer.value.text()[:300]
    if status == 200:
        page.wait_for_function(
            "() => window.__settled && !document.querySelector('.htmx-request, .htmx-swapping, .htmx-settling')")


def _lost(page, path, act):
    """Act while every request to ``path`` is dropped on the way."""
    page.route(f"**{path}", lambda route: route.abort())
    try:
        with page.expect_event("requestfailed", lambda r: r.url.endswith(path)):
            act()
    finally:
        page.unroute(f"**{path}")


def _continue_is_refused(page, held):
    """Continue to Run, or Back to Run: the setup page's one primary button."""
    with page.expect_response(lambda r: r.url.endswith("/setup")) as answer:
        page.click("#wizard-nav-step-1 .btn-primary")
    assert answer.value.status == 409, answer.value.text()[:300]
    page.wait_for_load_state("networkidle")
    assert "/runs/new/step/1" in page.url
    expect(page.locator("#error-banner")).to_contain_text(f"The run has {held}.")
    for box in BOXES:
        if page.locator(box).count():
            expect(page.locator(box)).to_be_enabled()


@pytest.mark.browser
def test_a_lost_instrument_save(logged_in_page, base_url, app_ctx, created_runs):
    page = logged_in_page
    run_id = _new_run(page, created_runs)
    stored = app_ctx.run_repo.get_by_id(run_id).instrument_platform.value
    assert stored != NOVASEQ_6000

    _lost(page, "/instrument", lambda: page.select_option("#instrument_platform", NOVASEQ_6000))

    _continue_is_refused(page, f"Platform: {stored}")
    assert app_ctx.run_repo.get_by_id(run_id).instrument_platform.value == stored


@pytest.mark.browser
def test_a_lost_i5_workflow_save(logged_in_page, base_url, app_ctx, created_runs):
    page = logged_in_page
    run_id = _new_run(page, created_runs)
    _settled(page, "/instrument", lambda: page.select_option("#instrument_platform", NOVASEQ_6000))
    assert app_ctx.run_repo.get_by_id(run_id).i5_workflow == "v1.5 reagents"

    _lost(page, "/i5-workflow", lambda: page.select_option("#i5_workflow", "v1.0 reagents"))

    _continue_is_refused(page, "i5 workflow: v1.5 reagents")
    assert app_ctx.run_repo.get_by_id(run_id).i5_workflow == "v1.5 reagents"


@pytest.mark.browser
def test_a_refused_reagent_kit(logged_in_page, base_url, app_ctx, created_runs):
    """No request lost: the kit's own save is refused while a sample has an
    Override Cycles typed by hand, and the select still shows that kit."""
    from seqsetup.models.sample import Sample
    from seqsetup.models.sequencing_run import RunCycles

    page = logged_in_page
    run_id = _new_run(page, created_runs)
    run = app_ctx.run_repo.get_by_id(run_id)
    run.run_cycles = RunCycles(149, 149, 10, 10)
    run.add_sample(Sample(sample_id="TYPED-1", lanes=[1], override_cycles="U8Y141;N10;N10;Y149"))
    app_ctx.run_repo.save(run)
    page.goto(f"{base_url}/runs/new/step/1?run_id={run_id}")
    page.wait_for_load_state("networkidle")
    kept = page.locator("#reagent-kit-select").input_value()
    other = [v for v in page.locator("#reagent-kit-select option").evaluate_all(
        "os => os.map(o => o.value)") if v != kept][0]

    _settled(page, "/reagent-kit", lambda: page.select_option("#reagent-kit-select", other), 400)
    expect(page.locator("#reagent-kit-select")).to_have_value(other)

    _continue_is_refused(page, f"Reagent Kit: {kept} cycles")
    assert app_ctx.run_repo.get_by_id(run_id).reagent_cycles == int(kept)


@pytest.mark.browser
def test_the_boxes_are_off_while_continue_is_on_its_way(
        logged_in_page, base_url, app_ctx, created_runs):
    """Outside review of 7c6fa41, finding 1: a pick made while Continue was
    on its way queued behind it, and Continue went on to the run before that
    pick was saved."""
    page = logged_in_page
    run_id = _new_run(page, created_runs)
    _settled(page, "/instrument", lambda: page.select_option("#instrument_platform", NOVASEQ_6000))
    held = []
    page.route("**/setup", lambda route: held.append(route))
    try:
        page.click("#wizard-nav-step-1 .btn-primary")
        for _ in range(100):
            if held:
                break
            page.wait_for_timeout(50)
        assert held, "Continue was not sent"

        for box in (*BOXES, "#wizard-nav-step-1 .btn-primary", "text=Cancel"):
            expect(page.locator(box)).to_be_disabled()
        held[0].continue_()
    finally:
        page.unroute("**/setup")

    page.wait_for_url(f"{base_url}/runs/{run_id}")
    assert app_ctx.run_repo.get_by_id(run_id).i5_workflow == "v1.5 reagents"


@pytest.mark.browser
def test_the_page_reloaded_continues(logged_in_page, base_url, app_ctx, created_runs):
    """The refusal's own way out: the reloaded page shows the run as it is."""
    page = logged_in_page
    run_id = _new_run(page, created_runs)
    _lost(page, "/instrument", lambda: page.select_option("#instrument_platform", NOVASEQ_6000))
    _continue_is_refused(
        page, f"Platform: {app_ctx.run_repo.get_by_id(run_id).instrument_platform.value}")

    page.reload()
    page.wait_for_load_state("networkidle")
    page.click("#wizard-nav-step-1 .btn-primary")

    page.wait_for_url(f"{base_url}/runs/{run_id}")
