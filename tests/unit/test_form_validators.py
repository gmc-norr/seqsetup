"""Tests for shared Pydantic form validators."""

import pytest

from seqsetup.forms.validators import (
    clamp,
    strip_and_truncate,
)


class TestStripAndTruncate:
    def test_strips_whitespace(self):
        assert strip_and_truncate(256)("  hello  ") == "hello"

    def test_truncates_to_max_len(self):
        assert strip_and_truncate(5)("hello world") == "hello"

    def test_strip_happens_before_truncate(self):
        assert strip_and_truncate(5)("   hello world   ") == "hello"

    def test_none_becomes_empty(self):
        assert strip_and_truncate(256)(None) == ""

    def test_empty_becomes_empty(self):
        assert strip_and_truncate(256)("") == ""


class TestClamp:
    def test_in_range_unchanged(self):
        assert clamp(0, 10)(5) == 5

    def test_below_min_clamps_up(self):
        assert clamp(0, 10)(-5) == 0

    def test_above_max_clamps_down(self):
        assert clamp(0, 10)(99) == 10

    def test_string_int_accepted(self):
        assert clamp(0, 10)("5") == 5

    def test_non_int_raises(self):
        with pytest.raises(ValueError):
            clamp(0, 10)("not an int")
