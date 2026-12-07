"""The container log's copy of a line is scrubbed (review 2026-10-28,
tests-health M25).

SeqSetup writes each of its lines to stderr -- the container log -- through
the same ScrubbingFilter as the Logs page buffer, so a connection string's
password never reaches it. Leaving the filter off that handler passed the
whole suite.
"""

import io
import logging

from seqsetup.services.log_capture import get_stderr_handler


def test_a_password_in_a_line_does_not_reach_the_container_log():
    handler = get_stderr_handler()
    seen = io.StringIO()
    old = handler.setStream(seen)
    try:
        record = logging.LogRecord("seqsetup.test", logging.ERROR, __file__, 1,
                                   "could not reach %s", ("mongodb://seq:hunter2@db:27017",), None)
        handler.handle(record)
    finally:
        handler.setStream(old)
    assert "could not reach" in seen.getvalue()
    assert "hunter2" not in seen.getvalue()
