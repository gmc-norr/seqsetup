"""uvicorn's own lines keep their values when it writes colours (review
2026-10-28, ops-docs).

ScrubbingFilter sits on the "uvicorn" and "uvicorn.error" loggers: it renders
the message, scrubs it and clears record.args. When stdout is a terminal
(`pixi run serve`, `docker run -t`, a compose service with `tty: true`),
uvicorn's formatter re-renders the line from its own `color_message` extra
with record.args, which were empty: the container log read "Uvicorn running
on %s://%s:%d". The filter now drops `color_message`, so the scrubbed line
is the one written, and a value scrubbed out of it cannot come back.
"""

import io
import logging

from uvicorn.logging import DefaultFormatter

from seqsetup.services.log_capture import install_scrubbing_filter


class TestUvicornLinesKeepTheirValues:
    """The start-up line an operator reads to learn the address."""

    def _line(self, use_colors: bool) -> str:
        install_scrubbing_filter(["seqsetup"])
        logger = logging.getLogger("uvicorn.error")
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(DefaultFormatter("%(levelprefix)s %(message)s", use_colors=use_colors))
        logger.addHandler(handler)
        old_level, old_propagate = logger.level, logger.propagate
        logger.setLevel(logging.INFO)
        logger.propagate = False
        try:
            # As uvicorn/server.py writes it.
            logger.info(
                "Uvicorn running on %s://%s:%d (Press CTRL+C to quit)",
                "http", "0.0.0.0", 5001,
                extra={"color_message": "Uvicorn running on %s://%s:%d (Press CTRL+C to quit)"},
            )
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)
            logger.propagate = old_propagate
        return stream.getvalue()

    def test_the_line_names_the_address_without_colours(self):
        line = self._line(use_colors=False)
        assert "http://0.0.0.0:5001" in line

    def test_the_line_names_the_address_with_colours(self):
        line = self._line(use_colors=True)
        assert "http://0.0.0.0:5001" in line, f"uvicorn wrote {line!r}"

    def test_a_secret_in_the_values_stays_scrubbed_with_colours(self):
        install_scrubbing_filter(["seqsetup"])
        logger = logging.getLogger("uvicorn.error")
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(DefaultFormatter("%(levelprefix)s %(message)s", use_colors=True))
        logger.addHandler(handler)
        old_level, old_propagate = logger.level, logger.propagate
        logger.setLevel(logging.INFO)
        logger.propagate = False
        try:
            logger.info("connecting to %s", "mongodb://user:hunter2@db:27017",
                        extra={"color_message": "connecting to %s"})
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)
            logger.propagate = old_propagate
        assert "hunter2" not in stream.getvalue()
