"""The dark-start error names the i5 as the instrument reads it (review
2026-10-28, ui-pages).

A NovaSeq X reads the i5 as the reverse complement, so a stored i5 ending in
CC is read starting GG. The check was right to refuse it, but the issue line
and the Mark Ready refusal named only the stored sequence, which does not
start with GG. Both now add the sequence as read when it differs.
"""

import html
import re

from seqsetup.models.index import Index, IndexPair, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun
from seqsetup.models.validation import DarkCycleError

from .conftest import hold_edit_lock, seed_profiles

ORIGIN = {"Origin": "http://testserver", "HX-Request": "true"}


def _run(ctx, i7="ATTACTCG", i5="AGTCAACC"):
    seed_profiles(ctx)
    run = SequencingRun(id="dark-i5", run_name="Dark i5",
                        instrument_platform=InstrumentPlatform.NOVASEQ_X,
                        flowcell_type="10B", run_cycles=RunCycles(151, 151, 8, 8))
    run.add_sample(Sample(sample_id="S1", test_id="WGS", test_version="1", lanes=[1],
                          index_pair=IndexPair(
                              id="p1", name="p1",
                              index1=Index(name="a7", sequence=i7, index_type=IndexType.I7),
                              index2=Index(name="a5", sequence=i5, index_type=IndexType.I5))))
    run.add_sample(Sample(sample_id="S2", test_id="WGS", test_version="1", lanes=[1],
                          index_pair=IndexPair(
                              id="p2", name="p2",
                              index1=Index(name="b7", sequence="TCCGGAGA", index_type=IndexType.I7),
                              index2=Index(name="b5", sequence="ATAGAGGC", index_type=IndexType.I5))))
    ctx.run_repo.save(run)


def _text(response):
    """The response's words, one space apart, with none just inside brackets."""
    text = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", response.text)).split())
    return re.sub(r"\s+\)", ")", re.sub(r"\(\s+", "(", text))


class TestTheReadSequenceIsNamed:
    """An i5 read as its reverse complement: stored AGTCAACC, read GGTTGACT."""

    def test_the_check_page_names_the_sequence_as_read(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx)
        text = _text(logged_in_client.get("/runs/dark-i5/validation"))
        assert "i5 index AGTCAACC (read as GGTTGACT) starts with two dark bases (GG)" in text

    def test_the_mark_ready_refusal_names_the_sequence_as_read(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx)
        hold_edit_lock(ctx, "dark-i5")
        text = _text(logged_in_client.post("/runs/dark-i5/status/ready", headers=ORIGIN))
        assert "S1: i5 index (AGTCAACC, read as GGTTGACT) starts with two dark bases (GG)" in text


class TestASequenceReadAsStoredIsNamedOnce:
    """The i7, and an i5 read as stored, need no second sequence."""

    def test_an_i7_is_named_once_on_the_check_page(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, i7="GGTTACCA", i5="ATAGAGGC")
        text = _text(logged_in_client.get("/runs/dark-i5/validation"))
        assert "i7 index GGTTACCA starts with two dark bases (GG)" in text
        assert "read as" not in text

    def test_the_description_without_a_read_sequence(self):
        error = DarkCycleError(sample_id="s", sample_name="S1", index_type="i7",
                               sequence="GGTTACCA", dark_base="G")
        assert error.description == "S1: i7 index (GGTTACCA) starts with two dark bases (GG)"
