"""Add Samples has a tab for each way in: Paste, File and, while the LIMS is
on, From LIMS. One tab shows at a time, and Preview sends only the open tab's
input: a file chosen and then left on the File tab once beat the rows typed
in the paste box, and those rows were left out without a word."""

from urllib.parse import urlsplit

import pytest
from playwright.sync_api import expect

from seqsetup.models.sample_api_config import SampleApiConfig

PASTED = "PASTED-01,WGS"
FILE = {"name": "rows.csv", "mimeType": "text/csv", "buffer": b"sample_id\nFILE-01\n"}


@pytest.fixture
def lims_on(app_ctx):
    before = app_ctx.sample_api_config_repo.get()
    app_ctx.sample_api_config_repo.save(
        SampleApiConfig(base_url="https://lims.example.org/api", enabled=True))
    yield
    app_ctx.sample_api_config_repo.save(before)


def _open(page, base_url, run_id):
    page.goto(f"{base_url}/runs/{run_id}")
    page.wait_for_load_state("networkidle")
    page.click("summary.paste-section-summary")


def _tab(page, name):
    tabs = page.get_by_role("group", name="How to add samples")
    return tabs.get_by_role("button", name=name, exact=True)


def _preview(page):
    """A refilled form posts to /samples/preview?edited=1."""
    with page.expect_response(
            lambda r: urlsplit(r.url).path.endswith("/samples/preview") and r.status == 200):
        page.click(".paste-form button[type=submit]")


@pytest.mark.browser
def test_the_paste_tab_is_open_first(logged_in_page, base_url, mutable_run_id):
    page = logged_in_page
    _open(page, base_url, mutable_run_id)

    expect(_tab(page, "Paste")).to_have_attribute("aria-pressed", "true")
    expect(page.locator("#paste_data")).to_be_visible()
    expect(page.locator("#sample_file")).to_be_hidden()
    expect(_tab(page, "From LIMS")).to_have_count(0)


@pytest.mark.browser
def test_the_file_tab_shows_the_file_box_only(logged_in_page, base_url, mutable_run_id):
    page = logged_in_page
    _open(page, base_url, mutable_run_id)

    _tab(page, "File").click()

    expect(_tab(page, "File")).to_have_attribute("aria-pressed", "true")
    expect(_tab(page, "Paste")).to_have_attribute("aria-pressed", "false")
    expect(page.locator("#sample_file")).to_be_visible()
    expect(page.locator("#paste_data")).to_be_hidden()


@pytest.mark.browser
def test_a_file_left_on_the_file_tab_is_not_sent(logged_in_page, base_url, mutable_run_id):
    page = logged_in_page
    _open(page, base_url, mutable_run_id)
    _tab(page, "File").click()
    page.set_input_files("#sample_file", files=[FILE])
    _tab(page, "Paste").click()
    page.fill("#paste_data", PASTED)

    _preview(page)

    preview = page.locator(".paste-preview")
    expect(preview).to_contain_text("PASTED-01")
    expect(preview).to_contain_text("Pasted text")
    expect(preview).not_to_contain_text("FILE-01")


@pytest.mark.browser
def test_rows_left_on_the_paste_tab_are_not_sent(logged_in_page, base_url, mutable_run_id):
    page = logged_in_page
    _open(page, base_url, mutable_run_id)
    page.fill("#paste_data", PASTED)
    _tab(page, "File").click()
    page.set_input_files("#sample_file", files=[FILE])

    _preview(page)

    preview = page.locator(".paste-preview")
    expect(preview).to_contain_text("FILE-01")
    expect(preview).to_contain_text("File rows.csv")
    expect(preview).not_to_contain_text("PASTED-01")


@pytest.mark.browser
@pytest.mark.parametrize("button", ["Back to edit", "Edit paste"])
def test_editing_after_a_file_shows_its_rows_in_the_paste_box(
        logged_in_page, base_url, mutable_run_id, button):
    """The browser cannot put a file back in a file box, so the rows it read
    come back as text to edit, on the Paste tab."""
    page = logged_in_page
    _open(page, base_url, mutable_run_id)
    _tab(page, "File").click()
    page.set_input_files("#sample_file", files=[FILE])
    _preview(page)

    page.locator(".paste-preview").get_by_role("button", name=button, exact=True).click()

    expect(_tab(page, "Paste")).to_have_attribute("aria-pressed", "true")
    expect(page.locator("#paste_data")).to_be_visible()
    expect(page.locator("#paste_data")).to_have_value("sample_id\nFILE-01\n")


@pytest.mark.browser
def test_a_tab_click_leaves_the_preview(logged_in_page, base_url, mutable_run_id):
    """Outside review of e7353a0: the File tab lit up but the paste's preview
    stayed, with no file box to pick from."""
    page = logged_in_page
    _open(page, base_url, mutable_run_id)
    page.fill("#paste_data", PASTED)
    _preview(page)

    _tab(page, "File").click()

    expect(page.locator(".paste-preview")).to_be_hidden()
    expect(page.locator("#sample_file")).to_be_visible()
    expect(page.locator("#paste_data")).to_be_hidden()


@pytest.mark.browser
def test_a_file_picked_after_leaving_a_paste_preview_is_read_alone(
        logged_in_page, base_url, mutable_run_id):
    """The rows left in the hidden paste box are not sent with the file."""
    page = logged_in_page
    _open(page, base_url, mutable_run_id)
    page.fill("#paste_data", PASTED)
    _preview(page)
    _tab(page, "File").click()
    page.set_input_files("#sample_file", files=[FILE])

    _preview(page)

    preview = page.locator(".paste-preview")
    expect(preview).to_contain_text("File rows.csv")
    expect(preview).to_contain_text("FILE-01")
    expect(preview).not_to_contain_text("PASTED-01")


@pytest.mark.browser
def test_the_paste_tab_after_a_file_preview_shows_its_rows(
        logged_in_page, base_url, mutable_run_id):
    page = logged_in_page
    _open(page, base_url, mutable_run_id)
    _tab(page, "File").click()
    page.set_input_files("#sample_file", files=[FILE])
    _preview(page)

    _tab(page, "Paste").click()

    expect(page.locator(".paste-preview")).to_be_hidden()
    expect(page.locator("#paste_data")).to_have_value("sample_id\nFILE-01\n")


@pytest.mark.browser
@pytest.mark.parametrize("key", ["Enter", "Space"])
def test_the_keyboard_moves_between_tabs(logged_in_page, base_url, mutable_run_id, key):
    page = logged_in_page
    _open(page, base_url, mutable_run_id)
    _tab(page, "Paste").focus()

    page.keyboard.press("Tab")
    page.keyboard.press(key)

    expect(_tab(page, "File")).to_be_focused()
    expect(_tab(page, "File")).to_have_attribute("aria-pressed", "true")
    expect(page.locator("#sample_file")).to_be_visible()


@pytest.mark.browser
def test_the_lims_tab_holds_load_worklists(logged_in_page, base_url, mutable_run_id, lims_on):
    page = logged_in_page
    _open(page, base_url, mutable_run_id)
    load = page.get_by_role("button", name="Load Worklists")
    expect(load).to_be_hidden()

    _tab(page, "From LIMS").click()

    expect(load).to_be_visible()
    expect(page.locator("#paste_data")).to_be_hidden()
    expect(page.locator("#sample_file")).to_be_hidden()
    expect(page.locator(".paste-form button[type=submit]")).to_be_hidden()
