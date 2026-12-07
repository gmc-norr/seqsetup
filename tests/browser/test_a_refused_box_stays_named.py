"""A row box whose save was refused stays named on the page (review
2026-10-28, editing-browser).

A refused row box keeps what was typed (F3), and only the error banner said
it was not saved. The next refusal of any other request replaced the banner,
so the first box went on showing a value the run does not hold with nothing
on the page about it. Each refused box now leaves its own note in
#row-setting-notes, which no other message replaces, until that box saves.
"""

import pytest

REFUSED = "Y150;I8;I8;Y151"   # does not fit 151/8/8/151: the route refuses it


def _open(page, base_url, run_id):
    page.goto(f"{base_url}/runs/{run_id}")
    page.wait_for_load_state("networkidle")


def _type(page, selector, value):
    with page.expect_response(lambda r: r.url.endswith("/settings")) as answer:
        page.fill(selector, value)
        page.locator(selector).press("Tab")
    page.wait_for_timeout(300)
    return answer.value.status


@pytest.mark.browser
def test_a_refused_box_stays_named_after_another_refusal(
        logged_in_page, base_url, app_ctx, mutable_run_id):
    page = logged_in_page
    run_id = mutable_run_id
    _open(page, base_url, run_id)
    box1 = f"#override-cycles-{run_id}-s1"
    box2 = f"#mismatch-i7-{run_id}-s2"

    assert _type(page, box1, REFUSED) == 400
    assert _type(page, box2, "7") == 400          # mismatches are 0, 1 or 2
    notes = page.locator("#row-setting-notes").inner_text()

    assert page.locator(box1).input_value() == REFUSED
    assert "MUT-01" in notes and REFUSED in notes and "was not saved" in notes
    assert "MUT-02" in notes


@pytest.mark.browser
def test_the_note_goes_when_the_box_saves(logged_in_page, base_url, app_ctx, mutable_run_id):
    page = logged_in_page
    run_id = mutable_run_id
    _open(page, base_url, run_id)
    box = f"#mismatch-i7-{run_id}-s2"
    assert _type(page, box, "7") == 400
    assert "MUT-02" in page.locator("#row-setting-notes").inner_text()
    assert _type(page, box, "2") == 200
    assert "MUT-02" not in page.locator("#row-setting-notes").inner_text()
