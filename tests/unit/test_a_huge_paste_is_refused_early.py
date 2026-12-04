"""A paste with more rows than a run takes is refused before every row is
read (review 2026-10-28, ingest; the user's word of 2026-11-18).

The reader kept every non-blank row before it counted samples, so a 1 MB
paste of short lines peaked at 229 MiB and a 10 MB one, which any signed-in
user may send, at over 2 GB. Every non-blank row is a sample or a reason to
refuse the paste, so one with more rows than the sample cap plus a header was
always refused; one with more rows than twice the cap and a header is now
refused with the cap's own message as soon as the reader has seen one row too
many. A paste with fewer rows is read whole, as before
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


HEADER = "sample_id\ttest_id\tindex_i7\n"
ROW_KINDS = {
    "good": "S{k}\tWGS\tACGTACGT\n",
    "no id": "\tWGS\tACGTACGT\n",
    "zero id": "0\tWGS\tACGTACGT\n",
    "bad index": "S{k}\tWGS\tACGTXYZT\n",
}


def _outcome(text):
    try:
        return [s.sample_id for s in read_pasted_samples(text).samples]
    except ValueError as refused:
        return str(refused)


class TestARowFaultNearTheCapIsStillNamed:
    """The early refusal counted rows, not samples, so a paste that fit the
    cap but for a few rows with no Sample ID was told "Too many samples" and
    no longer which rows to fix (outside review of 8d8afb8, finding 6). A
    paste is now read whole up to twice the cap and a header, and gets the
    answer it always got; only one with more rows is refused unread."""

    def test_4999_samples_and_two_rows_without_an_id_names_the_rows(self):
        rows = [f"S{k}\tWGS" for k in range(1, 5000)]
        rows.insert(16, "\tWGS")
        rows.insert(992, "\tWGS")
        message = _outcome("sample_id\ttest_id\n" + "\n".join(rows) + "\n")
        assert message == ("Row(s) 18, 994: sample_id is required. "
                           "Either supply a sample_id or remove the row entirely.")

    def test_every_paste_up_to_twice_the_cap_reads_as_with_no_early_refusal(self, monkeypatch):
        """With a cap of 3: every paste of up to 6 rows of four kinds under a
        header, 5,461 of them, has the outcome it has with the early refusal
        switched off."""
        from itertools import product

        monkeypatch.setattr(sample_parser, "MAX_SAMPLES_PER_RUN", 3)
        pastes = [HEADER + "".join(ROW_KINDS[kind].format(k=k) for k, kind in enumerate(kinds))
                  for n in range(7) for kinds in product(ROW_KINDS, repeat=n)]
        assert len(pastes) == 5461
        with_it = [_outcome(text) for text in pastes]
        monkeypatch.setattr(sample_parser, "_most_rows_read", lambda: 10**9)
        without_it = [_outcome(text) for text in pastes]
        differ = [(text, a, b) for text, a, b in zip(pastes, with_it, without_it) if a != b]
        assert differ == []
        # The family is not all one answer: rows are named, an index is
        # refused, the cap is met and samples are read.
        seen = {a.split(":")[0].split("(")[0] if isinstance(a, str) else "read" for a in with_it}
        assert seen == {"read", "Row", "Too many samples", "Invalid characters in index1 for sample 'S0'",
                        "Invalid characters in index1 for sample 'S1'",
                        "Invalid characters in index1 for sample 'S2'",
                        "Invalid characters in index1 for sample 'S3'",
                        "Invalid characters in index1 for sample 'S4'",
                        "Invalid characters in index1 for sample 'S5'"}, seen

    def test_one_row_more_than_twice_the_cap_and_a_header_is_refused_unread(self, monkeypatch):
        """Seven rows with no Sample ID under a header, cap 3: eight rows."""
        monkeypatch.setattr(sample_parser, "MAX_SAMPLES_PER_RUN", 3)
        assert _outcome(HEADER + ROW_KINDS["no id"] * 6).startswith("Row(s) 2, 3, 4, 5, 6, 7:")
        assert _outcome(HEADER + ROW_KINDS["no id"] * 7).startswith(
            "Too many samples: a run accepts a maximum of 3.")
