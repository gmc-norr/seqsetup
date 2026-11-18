"""A paste with more rows than a run takes is refused before every row is
read (review 2026-10-28, ingest; the user's word of 2026-11-18).

The reader kept every non-blank row before it counted samples, so a 1 MB
paste of short lines peaked at 229 MiB and a 10 MB one, which any signed-in
user may send, at over 2 GB. Every non-blank row is a sample or a reason to
refuse the paste, so one with more rows than the sample cap plus a header was
always refused; it is now refused with the cap's own message as soon as the
reader has seen one row too many. A paste within the cap reads as before
(tests/unit/test_paste_and_worklist_outcomes.py holds every recorded one).
"""

import tracemalloc

import pytest

from seqsetup.services import sample_parser
from seqsetup.services.sample_parser import read_pasted_samples


def _peak(text):
    tracemalloc.start()
    try:
        with pytest.raises(ValueError) as refused:
            read_pasted_samples(text)
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak, str(refused.value)


class TestAHugePaste:
    def test_one_megabyte_of_short_lines_stays_small(self):
        peak, message = _peak("a\n" * (512 * 1024))
        assert message.startswith("Too many samples")
        assert peak < 50 * 1024 * 1024, f"peak {peak / 2**20:.0f} MiB for a 1 MB paste"

    def test_a_huge_paste_with_another_fault_is_refused_for_its_size(self):
        peak, message = _peak("\n".join(f"S{k}\tWGS\tX" for k in range(200_000)))
        assert message.startswith("Too many samples")
        assert peak < 50 * 1024 * 1024


class TestAtTheCap:
    """With a cap of 3: a header and 3 samples is taken, one more is not."""

    @pytest.fixture(autouse=True)
    def _cap(self, monkeypatch):
        monkeypatch.setattr(sample_parser, "MAX_SAMPLES_PER_RUN", 3)

    def test_a_header_and_the_cap_is_read(self):
        result = read_pasted_samples("sample_id\ttest_id\nS1\tWGS\nS2\tWGS\nS3\tWGS\n")
        assert [s.sample_id for s in result.samples] == ["S1", "S2", "S3"]

    def test_the_cap_without_a_header_is_read(self):
        result = read_pasted_samples("S1\tWGS\nS2\tWGS\nS3\tWGS\n")
        assert [s.sample_id for s in result.samples] == ["S1", "S2", "S3"]

    @pytest.mark.parametrize("text", [
        "sample_id\ttest_id\nS1\tWGS\nS2\tWGS\nS3\tWGS\nS4\tWGS\n",
        "S1\tWGS\nS2\tWGS\nS3\tWGS\nS4\tWGS\n",
        "S1\tWGS\n\n\nS2\tWGS\nS3\tWGS\nS4\tWGS\nS5\tWGS\n",
    ])
    def test_one_more_is_refused_with_the_caps_message(self, text):
        with pytest.raises(ValueError, match="Too many samples: a run accepts a maximum of 3."):
            read_pasted_samples(text)
