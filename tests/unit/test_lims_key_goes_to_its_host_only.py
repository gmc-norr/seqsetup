"""The LIMS api-key goes to the server the operator named, and nowhere else
(review 2026-10-28, D14).

The key lives in the server's environment, so no page shows it. But an admin
types the LIMS address on Admin > Sample API, and every LIMS call sent the key
to whatever host that address named: an admin account, or a session someone
took over, could point it at a server of their own and read the key off the
first Load Worklists. ``SEQSETUP_LIMS_HOST`` names the LIMS server beside the
key; a call to any other host is refused before a name is resolved, and a key
with no host named stops the start.
"""

from pathlib import Path

import pytest

from seqsetup.models.sample_api_config import SampleApiConfig
from seqsetup.services import audit_log
from seqsetup.services import sample_api as sa

KEY = "s3cret-lims-key-AAAA"
HOST = "lims.example.org"


@pytest.fixture
def calls(monkeypatch):
    """Records what would have left this machine. No name is resolved and no
    socket is opened: a resolve or a connection that the pin should have
    stopped is recorded, and the connection then fails as a network error."""
    seen = {"resolved": [], "sent": [], "audited": []}

    def resolve(hostname):
        seen["resolved"].append(hostname)
        return [sa.ipaddress.ip_address("93.184.216.34")]

    class Conn:
        def __init__(self, **kw):
            self.host = kw["host"]

        def request(self, method, path, headers):
            seen["sent"].append((self.host, dict(headers)))
            raise OSError("no network in tests")

        def close(self):
            pass

    monkeypatch.setattr(sa, "_resolve_hostname_ips", resolve)
    monkeypatch.setattr(sa, "_throttle", lambda key: None)
    monkeypatch.setattr(sa, "_PinnedHTTPSConnection", Conn)
    monkeypatch.setattr(audit_log, "audit",
                        lambda event, **kw: seen["audited"].append((event, kw)))
    return seen


def _config(url: str) -> SampleApiConfig:
    return SampleApiConfig(base_url=url, enabled=True)


class TestTheStartNeedsTheHostBesideTheKey:

    def test_a_key_with_no_host_stops_the_start(self, monkeypatch):
        monkeypatch.setenv("SEQSETUP_LIMS_API_KEY", KEY)
        monkeypatch.delenv("SEQSETUP_LIMS_HOST", raising=False)

        with pytest.raises(RuntimeError) as stopped:
            sa.check_lims_host()

        assert "SEQSETUP_LIMS_HOST" in str(stopped.value)
        assert "SEQSETUP_LIMS_API_KEY" in str(stopped.value)
        assert KEY not in str(stopped.value)

    def test_a_key_with_an_empty_host_stops_the_start(self, monkeypatch):
        monkeypatch.setenv("SEQSETUP_LIMS_API_KEY", KEY)
        monkeypatch.setenv("SEQSETUP_LIMS_HOST", "")

        with pytest.raises(RuntimeError):
            sa.check_lims_host()

    # The value is a server's name, never an address: a scheme, a path or a
    # port would never equal a URL's host, so every call would be refused.
    @pytest.mark.parametrize("written", [
        "https://lims.example.org", "lims.example.org/api", "lims.example.org:443",
        " lims.example.org", "lims.example.org ", "lims.example.org\n",
        "user@lims.example.org", ".lims.example.org", "lims.example.org.",
        "lims example.org", "*.example.org", "lims..example.org", "fe80::1%eth0",
    ])
    def test_a_host_that_is_not_a_plain_name_stops_the_start(self, monkeypatch, written):
        monkeypatch.setenv("SEQSETUP_LIMS_API_KEY", KEY)
        monkeypatch.setenv("SEQSETUP_LIMS_HOST", written)

        with pytest.raises(RuntimeError) as stopped:
            sa.check_lims_host()

        assert "SEQSETUP_LIMS_HOST" in str(stopped.value)
        assert KEY not in str(stopped.value)

    @pytest.mark.parametrize("written", [HOST, "LIMS.Example.org", "10.1.2.3", "::1",
                                         "localhost", "lims-01.lab"])
    def test_a_key_with_a_plain_host_is_fine(self, monkeypatch, written):
        monkeypatch.setenv("SEQSETUP_LIMS_API_KEY", KEY)
        monkeypatch.setenv("SEQSETUP_LIMS_HOST", written)

        sa.check_lims_host()

    def test_neither_is_fine(self, monkeypatch):
        monkeypatch.delenv("SEQSETUP_LIMS_API_KEY", raising=False)
        monkeypatch.delenv("SEQSETUP_LIMS_HOST", raising=False)

        sa.check_lims_host()

    def test_a_host_with_no_key_is_fine(self, monkeypatch):
        monkeypatch.delenv("SEQSETUP_LIMS_API_KEY", raising=False)
        monkeypatch.setenv("SEQSETUP_LIMS_HOST", HOST)

        sa.check_lims_host()

    def test_the_start_runs_it(self):
        """app.py calls it beside the other start-up checks."""
        source = (Path(__file__).resolve().parents[2]
                  / "src" / "seqsetup" / "app.py").read_text(encoding="utf-8")

        assert "check_lims_host()" in source


class TestTheKeyGoesToTheNamedHostOnly:

    @pytest.fixture(autouse=True)
    def key_and_host(self, monkeypatch):
        monkeypatch.setenv("SEQSETUP_LIMS_API_KEY", KEY)
        monkeypatch.setenv("SEQSETUP_LIMS_HOST", HOST)

    # Another server, one whose name only ends or begins with the LIMS's, and
    # an address whose user part carries the LIMS's name.
    @pytest.mark.parametrize("url", [
        "https://attacker.example.net/api",
        "https://lims.example.org.attacker.example.net/api",
        "https://evil-lims.example.org/api",
        "https://lims.example.org@attacker.example.net/api",
        "https://93.184.216.34/api",
    ])
    def test_another_host_is_refused_before_its_name_is_resolved(self, calls, url):
        ok, message, worksheets, left_out = sa.fetch_worklists(_config(url))

        assert not ok and worksheets == [] and left_out == []
        assert "SEQSETUP_LIMS_HOST" in message and HOST in message
        assert KEY not in message
        assert calls["resolved"] == [] and calls["sent"] == []

    def test_the_refusal_is_audited(self, calls):
        sa.fetch_worklists(_config("https://attacker.example.net/api"))

        assert [event for event, _kw in calls["audited"]] == ["lims.url_blocked"]
        assert KEY not in repr(calls["audited"])

    def test_check_connection_is_refused_too(self, calls):
        ok, message = sa.check_connection(_config("https://attacker.example.net/api"))

        assert not ok and "SEQSETUP_LIMS_HOST" in message
        assert calls["sent"] == []

    def test_fetch_worklist_samples_is_refused_too(self, calls):
        ok, message, rows = sa.fetch_worklist_samples(
            _config("https://attacker.example.net/api"), "W1")

        assert not ok and "SEQSETUP_LIMS_HOST" in message and rows == []
        assert calls["sent"] == []

    @pytest.mark.parametrize("url", ["https://lims.example.org/api",
                                     "https://LIMS.Example.org/api",
                                     "https://lims.example.org:8443/api"])
    def test_the_named_host_gets_the_key(self, calls, url):
        sa.fetch_worklists(_config(url))

        assert calls["resolved"] == [HOST]
        assert [(host, headers["api-key"]) for host, headers in calls["sent"]] == [(HOST, KEY)]

    def test_a_host_named_in_capitals_matches(self, calls, monkeypatch):
        monkeypatch.setenv("SEQSETUP_LIMS_HOST", "LIMS.Example.ORG")

        sa.fetch_worklists(_config("https://lims.example.org/api"))

        assert len(calls["sent"]) == 1


class TestAKeyWithNoHostIsNeverSent:
    """The start stops on it; this is the client's own refusal, should the
    environment change under a running process."""

    def test_a_key_with_no_host_is_not_sent(self, calls, monkeypatch):
        monkeypatch.setenv("SEQSETUP_LIMS_API_KEY", KEY)
        monkeypatch.delenv("SEQSETUP_LIMS_HOST", raising=False)

        ok, message, _ws, _left = sa.fetch_worklists(_config("https://lims.example.org/api"))

        assert not ok and "SEQSETUP_LIMS_HOST" in message and KEY not in message
        assert calls["resolved"] == [] and calls["sent"] == []


class TestNoKeyNoHost:

    def test_with_neither_set_a_call_goes_out_without_a_key(self, calls, monkeypatch):
        monkeypatch.delenv("SEQSETUP_LIMS_API_KEY", raising=False)
        monkeypatch.delenv("SEQSETUP_LIMS_HOST", raising=False)

        sa.fetch_worklists(_config("https://lims.example.org/api"))

        assert len(calls["sent"]) == 1 and "api-key" not in calls["sent"][0][1]

    def test_a_named_host_holds_without_a_key_too(self, calls, monkeypatch):
        monkeypatch.delenv("SEQSETUP_LIMS_API_KEY", raising=False)
        monkeypatch.setenv("SEQSETUP_LIMS_HOST", HOST)

        ok, message, _ws, _left = sa.fetch_worklists(_config("https://attacker.example.net/api"))

        assert not ok and "SEQSETUP_LIMS_HOST" in message
        assert calls["sent"] == []
