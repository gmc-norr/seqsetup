"""Admin > Logs says when it lists only the newest lines (review 2026-10-28,
ops-docs).

The page lists at most 200 lines, newest first, while its header counts every
line the buffer holds ("Total: 450 / 2000 max"), so 250 lines were missing
from the list with no word. It now says when it shows only the newest 200.
"""

import logging

_LOG = logging.getLogger("seqsetup.test_logs_page")


class TestTheListSaysWhatItLeftOut:
    """More lines than the page lists, and fewer."""

    def test_more_lines_than_listed_is_said(self, logged_in_client):
        for i in range(450):
            _LOG.warning("logs page line %d", i)
        page = logged_in_client.get("/admin/logs").text
        assert "Showing the newest 200 lines; older ones are not listed." in page
        assert "logs page line 449" in page
        assert "logs page line 249" not in page

    def test_a_search_says_it_lists_the_newest_that_match(self, logged_in_client):
        for i in range(450):
            _LOG.warning("logs page line %d", i)
        page = logged_in_client.get("/admin/logs?search=logs+page+line").text
        assert "Showing the newest 200 lines that match; older ones are not listed." in page

    def test_fewer_lines_say_nothing(self, logged_in_client):
        from seqsetup.services.log_capture import clear_captured_logs
        clear_captured_logs()
        for i in range(5):
            _LOG.warning("logs page line %d", i)
        page = logged_in_client.get("/admin/logs").text
        assert "older ones are not listed" not in page
