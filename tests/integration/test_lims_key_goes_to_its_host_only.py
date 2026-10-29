"""An admin who points the LIMS address at another server sends it nothing
(review 2026-10-28, D14).

The api-key lives in the server's environment, but the address is typed on
Admin > Sample API, and the key went to whatever host it named. With
``SEQSETUP_LIMS_HOST`` naming the LIMS, saving another host's address sends
nothing, says why on the page, and leaves an audit row.
"""

import pytest

from seqsetup.services import sample_api as sample_api_module

KEY = "s3cr3t-LIMS-key-0123456789"
ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture
def the_lims_is_named(fresh_app, monkeypatch):
    _app, ctx, _db = fresh_app
    monkeypatch.setenv("SEQSETUP_LIMS_API_KEY", KEY)
    monkeypatch.setenv("SEQSETUP_LIMS_HOST", "lims.example.org")
    monkeypatch.setenv("SEQSETUP_LIMS_MIN_INTERVAL_MS", "0")

    def resolve(*args, **kwargs):
        raise AssertionError("no name may be looked up")

    monkeypatch.setattr(sample_api_module.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(sample_api_module.socket, "create_connection", resolve)
    return ctx


class TestTheAdminPage:

    def test_another_host_gets_nothing_and_the_page_says_why(
        self, logged_in_client, the_lims_is_named
    ):
        answer = logged_in_client.post(
            "/admin/settings/sample-api",
            data={"base_url": "https://attacker.example.net/api", "enabled": "on"},
            headers=ORIGIN)

        assert "SEQSETUP_LIMS_HOST" in answer.text, answer.text[:600]
        assert "lims.example.org" in answer.text
        assert KEY not in answer.text

    def test_the_refusal_leaves_an_audit_row(self, logged_in_client, the_lims_is_named):
        logged_in_client.post(
            "/admin/settings/sample-api",
            data={"base_url": "https://attacker.example.net/api", "enabled": "on"},
            headers=ORIGIN)

        (row,) = the_lims_is_named.audit_event_repo.search(
            limit=500, event_prefix="lims.url_blocked")
        assert "attacker.example.net" in row.target
        assert KEY not in repr(row)
