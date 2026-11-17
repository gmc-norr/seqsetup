"""The v1 sheet writes the i5 as the run's workflow reads it, whatever
RunInfo.xml marks (review 2026-10-28, tests-health W04).

bcl2fastq reads no reverse mark in RunInfo.xml, so the v1 Index2 column is
reversed exactly when the workflow reads the i5 reversed (reads_reversed),
while the v2 column also asks whether RunInfo.xml marks it
(index2_column_reversed). The two differ only on an instrument that marks the
reversed read, and no v1 instrument SeqSetup ships does -- but a lab's own
instrument file may say runinfo_marks_i5_reversed: true for a NovaSeq 6000.
No test told the two apart: the v1 writer reading the v2 rule passed the
whole suite and would have written such a run's i5 the wrong way round.
"""

from datetime import datetime

import pytest

from seqsetup.data.instruments import I5Direction
from seqsetup.models.index import Index, IndexPair, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun
from seqsetup.services import samplesheet_v1_exporter
from seqsetup.services.samplesheet_v1_exporter import SampleSheetV1Exporter

I7, I5, I5_RC = "ATTACTCG", "TATAGCCT", "AGGCTATA"


def _run() -> SequencingRun:
    return SequencingRun(
        id="w04", run_name="W04", instrument_platform=InstrumentPlatform.NOVASEQ_6000,
        created_by="tester", created_at=datetime(2026, 10, 4, 12, 0, 0),
        run_cycles=RunCycles(151, 151, 8, 8), i5_workflow="v1.5 reagents",
        samples=[Sample(id="s1", sample_id="S1", sample_name="S1", lanes=[1], index_pair=IndexPair(
            id="p1", name="p1",
            index1=Index(name="i7", sequence=I7, index_type=IndexType.I7),
            index2=Index(name="i5", sequence=I5, index_type=IndexType.I5),
        ))],
    )


class TestTheV1Index2Column:
    """A workflow reading the i5 reversed, with and without the RunInfo.xml mark."""

    @pytest.mark.parametrize("marked", [False, True])
    def test_a_reversed_read_is_written_reversed(self, monkeypatch, marked):
        monkeypatch.setattr(samplesheet_v1_exporter, "run_i5_direction",
                            lambda run: I5Direction("v1.5 reagents", "reverse-complement", marked))
        sheet = SampleSheetV1Exporter.export(_run())
        assert f"1,S1,S1,,{I7},{I5_RC}," in sheet.splitlines()

    @pytest.mark.parametrize("marked", [False, True])
    def test_a_forward_read_is_written_forward(self, monkeypatch, marked):
        monkeypatch.setattr(samplesheet_v1_exporter, "run_i5_direction",
                            lambda run: I5Direction("v1.0 reagents", "forward", marked))
        sheet = SampleSheetV1Exporter.export(_run())
        assert f"1,S1,S1,,{I7},{I5}," in sheet.splitlines()
