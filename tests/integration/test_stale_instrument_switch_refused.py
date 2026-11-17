"""A synced instrument's switch on a page loaded before a sync is refused
(review 2026-10-28, config).

Every config sync writes the instrument records with new ids, and Admin >
Instruments switches an instrument by that id. A switch pressed on a page
loaded before the latest sync (the scheduler syncs every 60 minutes by
default) matched no record, yet answered 200 and wrote an instrument.toggled
audit row. It is now refused (409, reload the page), changes nothing and
writes no row.
"""

import yaml

from seqsetup.data import instruments as instruments_module

from .test_group_a4 import _fake_github

ORIGIN = {"Origin": "http://testserver"}
NOVASEQ_X = "NovaSeq X Series"


def _instrument_file() -> str:
    data = dict(instruments_module._instruments[NOVASEQ_X], name=NOVASEQ_X, version="1.0.0")
    return yaml.safe_dump(data, sort_keys=False)


def _sync(ctx, monkeypatch):
    service = _fake_github(ctx, monkeypatch, {}, instrument_files={"nx.yaml": _instrument_file()})
    # The guard needs some test profile; an empty test folder is fine on a first sync.
    ok, message, _count = service.sync()
    assert "1 instruments" in message, message


class TestSwitchFromAPageLoadedBeforeASync:
    """The page shows an id the latest sync replaced."""

    def test_the_switch_is_refused_and_not_audited(self, logged_in_client, fresh_app, monkeypatch):
        _app, ctx, _db = fresh_app
        _sync(ctx, monkeypatch)
        page = logged_in_client.get("/admin/instruments")
        assert page.status_code == 200
        shown_id = ctx.instrument_definition_repo.get_by_name(NOVASEQ_X).id
        assert shown_id in page.text

        # The scheduled sync runs while the admin's page is open.
        _sync(ctx, monkeypatch)
        assert ctx.instrument_definition_repo.get_by_name(NOVASEQ_X).id != shown_id

        resp = logged_in_client.post(
            "/admin/instruments/synced/toggle",
            data={"instrument_id": shown_id, "enabled": "false"}, headers=ORIGIN)

        assert resp.status_code == 409
        assert "Reload the page" in resp.text
        assert ctx.instrument_definition_repo.get_by_name(NOVASEQ_X).enabled
        assert not [e for e in ctx.audit_event_repo.search(limit=20, event_prefix="instrument.toggled")
                    if e.target == shown_id]

    def test_a_switch_from_a_current_page_still_works(self, logged_in_client, fresh_app, monkeypatch):
        _app, ctx, _db = fresh_app
        _sync(ctx, monkeypatch)
        shown_id = ctx.instrument_definition_repo.get_by_name(NOVASEQ_X).id
        resp = logged_in_client.post(
            "/admin/instruments/synced/toggle",
            data={"instrument_id": shown_id, "enabled": "false"}, headers=ORIGIN)
        assert resp.status_code == 200
        assert not ctx.instrument_definition_repo.get_by_name(NOVASEQ_X).enabled
