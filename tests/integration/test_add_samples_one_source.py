"""A paste reads one source: the pasted rows or a file, never both.

The Add Samples panel has a tab for each way in -- Paste, File and, while the
LIMS is on, From LIMS -- and sends only the open tab's input. A request that
sends a file and pasted rows anyway is refused: the file used to win and the
pasted rows were left out without a word.
"""

import re

import pytest

from seqsetup.models.sample_api_config import SampleApiConfig
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, RunStatus, SequencingRun

from .conftest import hold_edit_lock

ORIGIN = {"Origin": "http://testserver"}
FILE_ROWS = "sample_id\nFILE-01\n"


@pytest.fixture
def run_id(fresh_app):
    _app, ctx, _db = fresh_app
    run = SequencingRun(
        id="one-source-run", run_name="One source run",
        instrument_platform=InstrumentPlatform.NOVASEQ_X, flowcell_type="10B",
        run_cycles=RunCycles(151, 151, 8, 8), status=RunStatus.DRAFT,
    )
    ctx.run_repo.save(run)
    hold_edit_lock(ctx, run.id)
    return run.id


def _post(client, run_id, path, *, paste=None, file=None):
    parts = {"lanes": (None, "1")}
    if paste is not None:
        parts["paste_data"] = (None, paste)
    if file is not None:
        parts["sample_file"] = ("rows.csv", file.encode(), "text/csv")
    return client.post(f"/runs/{run_id}/samples/{path}", files=parts, headers=ORIGIN)


class TestAFileAndPastedRowsAreRefused:

    def test_the_preview_refuses_both(self, logged_in_client, run_id):
        answer = _post(logged_in_client, run_id, "preview", paste="PASTED-01\n", file=FILE_ROWS)

        assert answer.status_code == 400
        assert "not both" in answer.text
        assert "FILE-01" not in answer.text and "PASTED-01" not in answer.text

    def test_add_refuses_both_and_adds_nothing(self, logged_in_client, fresh_app, run_id):
        _app, ctx, _db = fresh_app

        answer = _post(logged_in_client, run_id, "bulk", paste="PASTED-01\n", file=FILE_ROWS)

        assert answer.status_code == 400
        assert "not both" in answer.text
        assert ctx.run_repo.get_by_id(run_id).samples == []


class TestOneSourceIsRead:

    def test_a_file_alone_is_read(self, logged_in_client, run_id):
        answer = _post(logged_in_client, run_id, "preview", file=FILE_ROWS)

        assert answer.status_code == 200
        assert "FILE-01" in answer.text and "File rows.csv" in answer.text

    def test_pasted_rows_alone_are_read(self, logged_in_client, run_id):
        answer = _post(logged_in_client, run_id, "preview", paste="PASTED-01\n")

        assert answer.status_code == 200
        assert "PASTED-01" in answer.text

    # A blank box holds no rows, so reading the file leaves nothing out.
    @pytest.mark.parametrize("box", ["", "   ", "\r\n\r\n", "\t\n "])
    def test_a_file_beside_a_blank_paste_box_is_read(self, logged_in_client, run_id, box):
        answer = _post(logged_in_client, run_id, "preview", paste=box, file=FILE_ROWS)

        assert answer.status_code == 200
        assert "FILE-01" in answer.text


class TestThePanelHasATabPerWayIn:

    @staticmethod
    def _page(client, run_id):
        answer = client.get(f"/runs/{run_id}")
        assert answer.status_code == 200
        return answer.text

    def test_paste_and_file_tabs(self, logged_in_client, run_id):
        page = self._page(logged_in_client, run_id)

        assert re.findall(r'data-add-tab="(\w+)"', page) == ["paste", "file"]
        assert "Load Worklists" not in page

    def test_a_lims_tab_while_the_lims_is_on(self, logged_in_client, fresh_app, run_id):
        _app, ctx, _db = fresh_app
        ctx.sample_api_config_repo.save(
            SampleApiConfig(base_url="https://lims.example.org/api", enabled=True))

        page = self._page(logged_in_client, run_id)

        assert re.findall(r'data-add-tab="(\w+)"', page) == ["paste", "file", "lims"]
        assert "Load Worklists" in page

    def test_the_tabs_are_buttons_that_say_which_is_pressed(self, logged_in_client, run_id):
        """They switch on Tab and Enter or Space, as any button does, and do
        not claim to be ARIA tabs, whose arrow keys they would not answer
        (outside review of e7353a0)."""
        page = self._page(logged_in_client, run_id)

        buttons = re.findall(r'<button[^>]*data-add-tab="\w+"[^>]*>', page)
        pressed = [re.search(r'\saria-pressed="(\w+)"', b) for b in buttons]
        assert [p and p.group(1) for p in pressed] == ["true", "false"]
        assert 'role="tab' not in page
        assert 'role="group" aria-label="How to add samples"' in page

    def test_the_file_box_starts_switched_off(self, logged_in_client, run_id):
        """The Paste tab opens first, so only the paste box is sent until the
        File tab is picked -- also before the page's script has run."""
        page = self._page(logged_in_client, run_id)

        (file_box,) = re.findall(r'<input type="file"[^>]*name="sample_file"[^>]*>', page)
        assert re.search(r"\sdisabled[\s>]", file_box), file_box
