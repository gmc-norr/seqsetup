"""A paste form's text field sent as a file is a 400 (review 2026-10-28,
ingest).

A multipart part named paste_data or default_test_id sent as a file reached
str methods in the route as a bare 500. Only a hand-made request does this,
and nothing was saved; it is now refused with a 400 like every other
malformed form.
"""

import pytest

from fastapi.testclient import TestClient

from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun
from .conftest import hold_edit_lock

ORIGIN = {"Origin": "http://testserver"}


def _run(ctx):
    ctx.run_repo.save(SequencingRun(id="f-run", run_name="F", instrument_platform=InstrumentPlatform.NOVASEQ_X,
                                    flowcell_type="10B", run_cycles=RunCycles(151, 151, 10, 10)))
    hold_edit_lock(ctx, "f-run")


@pytest.mark.parametrize("field", ["paste_data", "default_test_id", "default_test_version", "lanes"])
def test_a_text_field_sent_as_a_file_is_a_400(logged_in_client, fresh_app, field):
    _app, ctx, _db = fresh_app
    _run(ctx)
    client = TestClient(logged_in_client.app, base_url="http://testserver", raise_server_exceptions=False,
                        cookies=logged_in_client.cookies)
    data = {"lanes": ["1"], "paste_data": "S1\n"}
    data.pop(field, None)
    for action in ("preview", "bulk"):
        r = client.post(f"/runs/f-run/samples/{action}", data=data,
                        files={field: ("x.txt", b"S1\n", "text/plain")}, headers=ORIGIN)
        assert r.status_code == 400, (action, r.status_code)
        assert "was sent as a file" in r.text
    assert ctx.run_repo.get_by_id("f-run").samples == []
