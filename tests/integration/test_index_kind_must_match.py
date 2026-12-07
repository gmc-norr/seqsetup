"""An index sent as the other kind, and a clear of a kind the page never
sends (review 2026-10-28, editing-server).

IndexKit.get_index_by_id searches the i7 and the i5 lists alike, so an i5's
id sent as an "i7" reached the model, which refused it as a bare 500; and a
clear-index with a kind other than i7 or i5 cleared both indexes. Only a
hand-made request does either (app.js sends the chip's own kind, and the
row's buttons send i7, i5 or nothing), but a clear that removes more than it
names loses an index without a word. Both are now a 400 that saves nothing.
"""

import json

import pytest
from starlette.testclient import TestClient

from .test_group_a1 import ORIGIN, RUN, _combo_kit, _run, _stored


@pytest.fixture
def client_500s_returned(fresh_app, logged_in_client):
    """The logged-in client, answering a server error as a 500 response
    rather than raising it into the test."""
    app, _ctx, _db = fresh_app
    c = TestClient(app, base_url="http://testserver", raise_server_exceptions=False)
    c.cookies = logged_in_client.cookies
    return c


def _kit(ctx):
    return _combo_kit(ctx, "Combo", ["ACGTACGTAC", "TGCATGCATG"], ["TTGGCCAATT", "AACCTTGGAA"])


class TestAnIndexOfTheOtherKindIsA400:
    """An i5 sent as an i7, or an i7 as an i5, on each assign route."""

    def test_single_assign(self, client_500s_returned, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, ["PAT1"])
        kit = _kit(ctx)
        before = _stored(ctx).to_dict()
        resp = client_500s_returned.post(f"/runs/{RUN}/samples/s1/assign-index", data={
            "index_id": "Combo_i5_A0", "index_type": "i7", "kit_id": kit.kit_id,
            "kit_fingerprint": kit.fingerprint(), "target_indexes": json.dumps([["", ""]]),
        }, headers=ORIGIN)
        assert resp.status_code == 400
        assert _stored(ctx).to_dict()["samples"] == before["samples"]

    def test_ticked_rows(self, client_500s_returned, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, ["PAT1", "PAT2"])
        kit = _kit(ctx)
        before = _stored(ctx).to_dict()
        resp = client_500s_returned.post(f"/runs/{RUN}/samples/assign-index-to-selected", data={
            "sample_ids": json.dumps(["s1", "s2"]), "index_id": "Combo_i7_A0",
            "index_type": "i5", "kit_id": kit.kit_id, "kit_fingerprint": kit.fingerprint(),
            "target_indexes": json.dumps([["", ""], ["", ""]]),
        }, headers=ORIGIN)
        assert resp.status_code == 400
        assert _stored(ctx).to_dict()["samples"] == before["samples"]

    def test_several_dropped(self, client_500s_returned, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, ["PAT1", "PAT2"])
        kit = _kit(ctx)
        before = _stored(ctx).to_dict()
        entries = [{"id": f"Combo_i5_A{k}", "type": "i7", "kit_id": kit.kit_id,
                    "kit_fingerprint": kit.fingerprint()} for k in (0, 1)]
        resp = client_500s_returned.post(f"/runs/{RUN}/samples/assign-indexes-bulk", data={
            "start_sample_id": "s1", "indexes_json": json.dumps(entries),
            "target_sample_ids": json.dumps(["s1", "s2"]),
            "target_indexes": json.dumps([["", ""], ["", ""]]),
        }, headers=ORIGIN)
        assert resp.status_code == 400
        assert _stored(ctx).to_dict()["samples"] == before["samples"]


class TestAClearOfAnUnknownKindClearsNothing:
    """Only i7, i5 or no kind (both) is a clear the page sends."""

    def test_unknown_index_type_does_not_clear_both(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, ["PAT1"])
        kit = _kit(ctx)
        for slot, idx in (("i7", "Combo_i7_A0"), ("i5", "Combo_i5_A0")):
            shown = _stored(ctx).get_sample("s1")
            r = logged_in_client.post(f"/runs/{RUN}/samples/s1/assign-index", data={
                "index_id": idx, "index_type": slot, "kit_id": kit.kit_id,
                "kit_fingerprint": kit.fingerprint(),
                "target_indexes": json.dumps([[shown.index1_sequence or "",
                                               shown.index2_sequence or ""]]),
            }, headers=ORIGIN)
            assert r.status_code == 200, r.text[:200]
        resp = logged_in_client.post(
            f"/runs/{RUN}/samples/s1/clear-index?index_type=I5",
            data={"target_indexes": json.dumps([["ACGTACGTAC", "TTGGCCAATT"]])},
            headers=ORIGIN)
        sample = _stored(ctx).get_sample("s1")
        assert resp.status_code == 400
        assert sample.index1_sequence == "ACGTACGTAC", "index_type=I5 cleared the i7 too"
        assert sample.index2_sequence == "TTGGCCAATT"
