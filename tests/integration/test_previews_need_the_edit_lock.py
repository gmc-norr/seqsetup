"""The previews and the LIMS lists need the run's edit lock (review
2026-10-28, tests-health M37).

The two previews, the worksheet list and the index fill's preview save
nothing, so they take get_editable_run_to_read -- the same checks as
get_editable_run without a turn. One of those checks is the edit lock: only
the person editing a Draft may preview a change to it. Dropping it passed the
whole suite.
"""

import pytest

from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun

from .conftest import hold_edit_lock

ORIGIN = {"Origin": "http://testserver"}


@pytest.mark.parametrize("method,path", [
    ("post", "/runs/locked/samples/preview"),
    ("get", "/runs/locked/samples/worklists"),
    ("get", "/runs/locked/samples/preview-worklist"),
    ("post", "/runs/locked/index-fill/preview"),
])
def test_someone_not_editing_the_run_is_refused(logged_in_client, fresh_app, method, path):
    _app, ctx, _db = fresh_app
    ctx.run_repo.save(SequencingRun(id="locked", run_name="Locked",
                                    instrument_platform=InstrumentPlatform.NOVASEQ_X,
                                    flowcell_type="10B", run_cycles=RunCycles(151, 151, 10, 10)))
    hold_edit_lock(ctx, "locked", "operator")
    if method == "post":
        answer = logged_in_client.post(path, data={"paste_data": "S1\n", "lanes": ["1"]},
                                       headers=ORIGIN)
    else:
        answer = logged_in_client.get(path)
    assert answer.status_code == 409, answer.text[:200]
