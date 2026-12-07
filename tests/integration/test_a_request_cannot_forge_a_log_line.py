"""One request cannot start a line of its own in the container log (review
2026-10-28, ops-docs; known N-81).

Every seqsetup.* line also goes to stderr, the container log, which the admin
guide calls the copy that survives a restart, and where an audit event that
could not be saved is the record. A request path is decoded before the
Origin check logs it, so a %0A in it ended SeqSetup's line and began one the
client wrote. The stderr handler now indents every line after a record's
first, so only SeqSetup begins a line; a CR is written as \\r.
"""

import io
import logging


ORIGIN_LESS = {}
FORGED = ("2026-10-28 19:00:00,000 UTC ERROR seqsetup.services.audit_log: "
          "Audit event could not be saved to the audit trail: FORGED")


class TestOneRequestCannotForgeAContainerLogLine:
    """An Origin-less POST whose path holds a line break and a forged line."""

    def test_a_newline_in_the_path_does_not_start_a_line(self, client):
        from seqsetup.services.log_capture import get_stderr_handler

        handler = get_stderr_handler()
        seen = io.StringIO()
        old = handler.setStream(seen)
        seqsetup_logger = logging.getLogger("seqsetup")
        added = handler not in seqsetup_logger.handlers
        if added:
            seqsetup_logger.addHandler(handler)
        try:
            path = "/x%0A" + FORGED.replace(" ", "%20").replace(":", "%3A").replace(",", "%2C")
            answer = client.post(path, data={}, headers=ORIGIN_LESS)
        finally:
            if added:
                seqsetup_logger.removeHandler(handler)
            handler.setStream(old)

        lines = seen.getvalue().splitlines()
        assert answer.status_code == 403
        forged = [line for line in lines if line.startswith(FORGED[:40])]
        assert not forged, f"the client's text began a container log line: {forged}"


class TestTheContainerLogKeepsOneRecordPerLine:
    """Every line after a record's first is indented, tracebacks included."""

    def _written(self, message, exc_info=None):
        from seqsetup.services.log_capture import get_stderr_handler
        handler = get_stderr_handler()
        record = logging.LogRecord("seqsetup.test", logging.ERROR, __file__, 1, message, (),
                                   exc_info)
        return handler.format(record)

    def test_a_line_break_in_a_message_is_indented(self):
        text = self._written("first\nsecond\rthird")
        assert text.splitlines()[1] == "    second\\rthird"
        assert text.splitlines()[0].endswith("seqsetup.test: first")

    def test_a_traceback_is_indented(self):
        try:
            raise ValueError("boom")
        except ValueError:
            import sys
            text = self._written("it failed", sys.exc_info())
        assert all(line.startswith("    ") for line in text.splitlines()[1:])
        assert "ValueError: boom" in text
