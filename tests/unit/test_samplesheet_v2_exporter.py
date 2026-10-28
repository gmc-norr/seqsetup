"""Tests for SampleSheet v2 exporter."""

from io import StringIO
from pathlib import Path

import pytest
import yaml

from seqsetup.models.analysis import Analysis, AnalysisType, DRAGENPipeline
from seqsetup.models.application_profile import ApplicationProfile
from seqsetup.models.index import Index, IndexPair, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import (
    InstrumentPlatform,
    RunCycles,
    SequencingRun,
)
from seqsetup.models.test_profile import ApplicationProfileReference, TestProfile
from seqsetup.services.samplesheet_v2_exporter import SampleSheetV2Exporter
from seqsetup.services.sheet_text import PLAIN_VERSION_RE

from ..sheet_through_profiles import (  # noqa: F401  (several are used below)
    _DEFAULT_FIELDS, _DEFAULT_SETTINGS, _StubAppProfileRepo, _StubTestProfileRepo,
    _bclconvert_profile, _repos_for, sheet as _sheet,
)


class TestThereIsOneWriter:
    """``export`` writes every application section from the profiles a
    sample's test names, so it needs both repositories. A second writer for
    the case where they were missing wrote another sheet -- another column
    order, a global OverrideCycles line production never writes -- and ran
    only in tests, which therefore proved nothing about the sheet a laboratory
    gets (review TH-1)."""

    @pytest.mark.parametrize("repos", [(None, None), ("test", None), (None, "app")])
    def test_without_both_repositories_it_refuses_in_its_own_words(self, sample_run, repos):
        test_repo, app_repo = repos
        if test_repo is not None:
            test_repo, _ = _repos_for(_bclconvert_profile())
        if app_repo is not None:
            _, app_repo = _repos_for(_bclconvert_profile())

        with pytest.raises(ValueError, match="both profile repositories"):
            SampleSheetV2Exporter.export(sample_run, test_repo, app_repo)

    def test_with_both_it_writes_the_bclconvert_section(self, sample_run):
        assert "[BCLConvert_Data]" in _sheet(sample_run)


class TestSampleSheetV2Exporter:
    """Tests for SampleSheetV2Exporter."""

    def test_export_header_section(self, sample_run):
        """Test [Header] section output."""
        output = _sheet(sample_run)

        assert "[Header]" in output
        assert "FileFormatVersion,2" in output
        assert "RunName,TestRun_001" in output
        assert "InstrumentPlatform,NovaSeqXSeries" in output

    def test_export_reads_section(self, sample_run):
        """Test [Reads] section output."""
        output = _sheet(sample_run)

        assert "[Reads]" in output
        assert "Read1Cycles,151" in output
        assert "Read2Cycles,151" in output
        assert "Index1Cycles,10" in output
        assert "Index2Cycles,10" in output

    def test_export_bclconvert_settings(self, sample_run):
        """Test [BCLConvert_Settings] section output."""
        output = _sheet(sample_run)

        assert "[BCLConvert_Settings]" in output
        assert "FastqCompressionFormat,gzip" in output
        # Barcode mismatches are in BCLConvert_Data, not Settings (only when custom values)

    def test_export_bclconvert_data(self, sample_run):
        """Test [BCLConvert_Data] section output."""
        output = _sheet(sample_run)

        assert "[BCLConvert_Data]" in output
        # Column names use capitalized Index/Index2 for IMS compatibility
        # Sample_Project is in Cloud_Data section as ProjectName
        assert "Sample_ID,Index,Index2" in output
        assert "Sample_001,ATTACTCG,TATAGCCT" in output

    def test_export_override_cycles_global(self, sample_run):
        """Test global OverrideCycles when all indexes same length.

        NovaSeq X reads the i5 reversed and its RunInfo.xml marks it, so BCL
        Convert reverses the Index 2 part before use: it is written reversed,
        N2I8 for an 8-base i5 on a 10-cycle read, as Illumina's NovaSeq X
        Settings page shows (spec 2026-10-04 group A2, §2).
        """
        output = _sheet(sample_run)
        # The writer this replaced wrote one OverrideCycles line into
        # [BCLConvert_Settings] when every sample shared it. Production writes
        # it per sample, in the Data row's OverrideCycles cell -- the same
        # instruction, where BCL Convert reads it for that sample.
        assert "Sample_001,ATTACTCG,TATAGCCT,Y151;I8N2;N2I8;Y151" in output

    def test_export_override_cycles_global_forward_instrument(self, i100_with_index_first):
        """Test global OverrideCycles for a forward-orientation instrument: the
        i100 as a lab's own file may list it, Index-first its standard."""
        run = SequencingRun(
            run_name="MiSeq Run",
            instrument_platform=InstrumentPlatform.MISEQ_I100,
            flowcell_type="25M",
            run_cycles=RunCycles(150, 150, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="p1",
                        name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )

        output = _sheet(run)

        # That i100's standard workflow (index-first) reads the i5 forward:
        # nothing is reversed. Production writes it in the sample's own row.
        assert "S1,ATTACTCG,TATAGCCT,Y150;I8N2;I8N2;Y150" in output

    def test_export_override_cycles_global_rc_instrument(self):
        """NextSeq 500/550 reads the i5 reversed and its RunInfo.xml does not
        mark it: the Index2 column is written reversed, and BCL Convert reads
        the mask in sequencing order, so the Index 2 part stays I8N2 (spec
        2026-10-04 group A2, §2).
        """
        run = SequencingRun(
            run_name="NextSeq Run",
            instrument_platform=InstrumentPlatform.NEXTSEQ_500_550,
            flowcell_type="High",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        output = _sheet(run)
        # Production writes the mask in the sample's own row, beside the
        # reversed Index2 it belongs to.
        assert "S1,ATTACTCG,AGGCTATA,Y151;I8N2;I8N2;Y151" in output

    # Where the Index 2 part is found (spec 2026-10-04 group A2, Tests): on
    # an instrument whose RunInfo.xml marks a reversed i5 read the Index 2
    # part is reversed; on NextSeq 500/550 (not marked) nothing is.
    MARKED = [
        pytest.param(InstrumentPlatform.NOVASEQ_X, "", id="novaseq-x"),
        pytest.param(InstrumentPlatform.MISEQ_I100, "Read-first", id="i100-read-first"),
    ]

    @staticmethod
    def _adjust(value: str, cycles: RunCycles, platform=InstrumentPlatform.NEXTSEQ_500_550,
                workflow: str = "") -> str:
        run = SequencingRun(instrument_platform=platform, i5_workflow=workflow,
                            run_cycles=cycles)
        return SampleSheetV2Exporter._adjust_override_cycles_for_instrument(value, run)

    @pytest.mark.parametrize("platform,workflow", MARKED)
    def test_adjust_override_cycles_comma_separator_on_marked_instrument(self, platform, workflow):
        """A legacy comma-separated OverrideCycles still gets its Index 2 part
        reversed. Previously split(';') saw one part and skipped it."""
        assert self._adjust("Y151,I8N2,I8N2,Y151", RunCycles(151, 151, 10, 10),
                            platform, workflow) == "Y151;I8N2;N2I8;Y151"

    def test_adjust_override_cycles_comma_separator_on_nextseq_500(self):
        assert self._adjust("Y151,I8N2,I8N2,Y151", RunCycles(151, 151, 10, 10)) == (
            "Y151;I8N2;I8N2;Y151")

    @pytest.mark.parametrize("platform,workflow", MARKED)
    def test_adjust_override_cycles_single_end_marked_instrument_flips_index2(
            self, platform, workflow):
        """A single-end run has three segments (no Read2); its Index 2 part
        is still found and reversed."""
        assert self._adjust("Y151;I10;I8N2", RunCycles(151, 0, 10, 10),
                            platform, workflow) == "Y151;I10;N2I8"

    def test_adjust_override_cycles_single_end_nextseq_500_unchanged(self):
        assert self._adjust("Y151;I10;I8N2", RunCycles(151, 0, 10, 10)) == "Y151;I10;I8N2"

    @pytest.mark.parametrize("platform,workflow", MARKED)
    def test_adjust_override_cycles_legacy_four_segments_still_flips(self, platform, workflow):
        """An older stored '...;Y0' value on a single-end run keeps the Index 2
        position it always had (validation blocks it from Ready, but legacy
        live exports must not get worse)."""
        assert self._adjust("Y151;I10;I8N2;Y0", RunCycles(151, 0, 10, 10),
                            platform, workflow) == "Y151;I10;N2I8;Y0"

    def test_adjust_override_cycles_legacy_four_segments_nextseq_500_unchanged(self):
        assert self._adjust("Y151;I10;I8N2;Y0", RunCycles(151, 0, 10, 10)) == (
            "Y151;I10;I8N2;Y0")

    @pytest.mark.parametrize("platform,workflow", MARKED)
    def test_adjust_override_cycles_single_index_marked_instrument_unchanged(
            self, platform, workflow):
        """No Index2 read (index2_cycles=0): nothing to reverse."""
        assert self._adjust("Y151;I8N2;Y151", RunCycles(151, 151, 10, 0),
                            platform, workflow) == "Y151;I8N2;Y151"

    def test_adjust_override_cycles_single_index_nextseq_500_unchanged(self):
        assert self._adjust("Y151;I8N2;Y151", RunCycles(151, 151, 10, 0)) == "Y151;I8N2;Y151"

    def test_comma_override_normalized_to_semicolon_on_forward_instrument(
            self, i100_with_index_first):
        """BCL Convert v2 uses ';' as the OverrideCycles separator; a legacy
        comma-form override must be normalized to ';' where nothing is
        reversed too, not emitted with literal commas the sequencer can't
        parse. MiSeq i100 index-first, as a lab's own file may list it, reads
        the i5 forward."""
        assert self._adjust("Y151,I8N2,I8N2,Y151", RunCycles(151, 151, 10, 10),
                            InstrumentPlatform.MISEQ_I100) == "Y151;I8N2;I8N2;Y151"

    def test_single_index_sample_gets_computed_override_not_blank(self):
        """In a run that forces per-sample OverrideCycles, a single-index sample
        (index1 only, no index_pair, no explicit override) must get a COMPUTED
        OverrideCycles, not a blank cell — the fallback now keys on has_index."""
        run = SequencingRun(
            run_name="Mixed",
            instrument_platform=InstrumentPlatform.NOVASEQ_X,  # N10 reads the same reversed
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(sample_id="DUAL", index_pair=IndexPair(
                    id="p1", name="p1",
                    index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                    index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5))),
                Sample(sample_id="SINGLE", index1=Index(
                    name="j7", sequence="GGGGCCCC", index_type=IndexType.I7)),
            ],
        )
        output = _sheet(run)
        # SINGLE: index1 8bp -> I8N2; absent index2 over 10 cycles -> N10.
        assert "Y151;I8N2;N10;Y151" in output

    def test_export_bclconvert_runtime_settings_emitted(self, sample_run):
        """no_lane_splitting / create_fastq_for_index_reads / adapter_behavior
        on the run model must appear in [BCLConvert_Settings]; silent drop
        would mean a clinician's toggle in the UI never reaches BCL Convert.
        """
        sample_run.no_lane_splitting = True
        sample_run.create_fastq_for_index_reads = True
        sample_run.adapter_behavior = "mask"
        output = _sheet(sample_run)
        assert "NoLaneSplitting,true" in output
        assert "CreateFastqForIndexReads,1" in output
        assert "AdapterBehavior,mask" in output

    def test_export_bclconvert_default_lane_split_emitted_as_false(self, sample_run):
        """Defaults still go on the wire so the value is deterministic — BCL
        Convert would otherwise apply its own default and the operator can't
        tell from the artifact what the run was configured for."""
        output = _sheet(sample_run)
        assert "NoLaneSplitting,false" in output
        assert "CreateFastqForIndexReads,0" in output
        # AdapterBehavior is omitted when "trim" (default) — see
        # _format_bclconvert_run_settings docstring.
        assert "AdapterBehavior" not in output

    def test_export_override_cycles_per_sample(self, sample_run):
        """Test per-sample OverrideCycles when indexes differ."""
        # Add sample with different index length
        sample_run.add_sample(
            Sample(
                sample_id="Sample_002",
                index_pair=IndexPair(
                    id="diff",
                    name="diff",
                    index1=Index(
                        name="i7", sequence="ATCGATCGATCG", index_type=IndexType.I7
                    ),
                    index2=Index(
                        name="i5", sequence="GCTAGCTACCGG", index_type=IndexType.I5
                    ),
                ),
            )
        )

        output = _sheet(sample_run)

        # Should have per-sample override cycles column
        assert "Sample_ID,Index,Index2,OverrideCycles" in output

    def test_export_with_lanes(self, sample_run):
        """Test export with lane assignments."""
        sample_run.samples[0].lanes = [1]

        output = _sheet(sample_run)

        # Production's own column order comes from the profile's DataFields:
        # Sample_ID first, then Lane (the writer this replaced put Lane first).
        assert "Sample_ID,Lane,Index,Index2" in output
        assert "Sample_001,1,ATTACTCG,TATAGCCT" in output

    def test_export_with_dragen_germline(self, sample_run, sample_analysis):
        """Test export with DRAGEN Germline analysis. Production writes the
        section from the DragenGermline profile the sample's test names -- the
        genome included -- not from the Analysis object."""
        sample_analysis.sample_ids = [sample_run.samples[0].sample_id]
        sample_run.analyses.append(sample_analysis)

        output = _sheet(sample_run)

        assert "[DragenGermline_Settings]" in output
        assert "[DragenGermline_Data]" in output
        # A profile's Data value is a column of the Data section, not a
        # Settings line (the writer this replaced wrote it as a line).
        assert "Sample_ID,ReferenceGenomeDir" in output
        assert "Sample_001,hg38" in output

    def test_export_escapes_csv_values(self):
        """Test that values with commas are properly escaped."""
        run = SequencingRun(
            run_name="Run, with comma",
            run_cycles=RunCycles(151, 151, 10, 10),
        )

        output = _sheet(run)

        assert '"Run, with comma"' in output

    def test_escape_csv_quotes_lone_cr(self):
        """A lone CR (Mac-style line ending) must be quoted, not written raw."""
        assert SampleSheetV2Exporter._escape_csv("foo\rbar") == '"foo\rbar"'

    def test_escape_csv_quotes_crlf(self):
        """A CRLF sequence must be quoted (the \\n already triggers, but the \\r should be preserved inside quotes)."""
        assert SampleSheetV2Exporter._escape_csv("foo\r\nbar") == '"foo\r\nbar"'

    def test_export_normalizes_legacy_comma_override_to_semicolon(self):
        """A legacy comma-separated override_cycles is normalized to the BCL
        Convert ';' separator on export (regardless of instrument), so it is a
        single CSV cell with the correct separator — not emitted with literal
        commas (which BCL Convert can't parse and which would also split the
        row). Per-sample OverrideCycles column is emitted only when global
        inference fails (samples disagree on effective index lengths), so two
        samples with different index lengths force the per-sample path.
        """
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    override_cycles="Y151,I8,I8,Y151",  # legacy comma-separated form
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),  # 8 bp
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
                Sample(
                    sample_id="S2",
                    index_pair=IndexPair(
                        id="p2", name="p2",
                        index1=Index(name="i7b", sequence="TCCGGAGAGG", index_type=IndexType.I7),  # 10 bp
                        index2=Index(name="i5b", sequence="ATAGAGGCAA", index_type=IndexType.I5),
                    ),
                ),
            ],
        )

        output = _sheet(run)
        # Normalized to ';' (BCL Convert separator); no literal comma remains, so
        # no CSV-quoting is needed and the row keeps the right column count.
        assert "Y151;I8;I8;Y151" in output
        assert '"Y151,I8,I8,Y151"' not in output

    def test_export_escapes_index_sequence_with_comma(self):
        """The BCLConvert_Data writer must CSV-escape index sequences: a stray
        comma must be quoted, not split the row into the wrong column
        count."""
        idx1 = Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7)
        # Index.__setattr__ refuses this now (review LIFECYCLE-3 / TH-3), so
        # the test reaches past the model on purpose: what is under test is
        # the writer's own escaping, which must hold even for bytes the model
        # would never let through.
        object.__setattr__(idx1, "sequence", "ATTAC,TCG")
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=idx1,
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        output = _sheet(run)
        assert '"ATTAC,TCG"' in output

    @pytest.mark.skip(reason="Retired with the second writer (review TH-1): "
                             "analysis.reference_genome reached only that writer's DRAGEN "
                             "sections. Production writes a DRAGEN section from the "
                             "profile, and a comma in a profile data value is held by "
                             "test_export_escapes_application_profile_data_value_with_comma.")
    def test_export_escapes_reference_genome_with_comma(self):
        """Retired: see the skip reason. The body is gone, so nobody reads it
        as a test that would pass if the marker were taken off."""

    def test_export_escapes_application_profile_data_value_with_comma(self):
        """profile.data fallback values must be CSV-quoted in the Data section.

        Admin-provided default values in an ApplicationProfile's ``data`` dict
        flow into BCLConvert_Data rows for fields the sample doesn't override.
        A comma in any such value would shift columns downstream."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=[
                Sample(
                    sample_id="S1",
                    test_id="WGS", test_version="1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        app_profile = ApplicationProfile(
            name="BCLConvertNextera",
            version="1.0.0",
            application_type="BclConvert",
            application_name="BCLConvert",
            settings={},
            data_fields=["Sample_ID", "Index", "Index2", "ExtraField"],
            data={"ExtraField": "value,with,commas"},
        )
        tp = TestProfile(
            test_type="WGS", test_name="WGS", version="1.0.0",
            application_profiles=[ApplicationProfileReference(profile_name="BCLConvertNextera", profile_version="1.0.0")],
        )
        test_profile_repo = _StubTestProfileRepo({"WGS": tp})
        app_profile_repo = _StubAppProfileRepo({("BCLConvertNextera", "1.0.0"): app_profile})

        output = SampleSheetV2Exporter.export(run, test_profile_repo, app_profile_repo)
        assert '"value,with,commas"' in output

    def test_export_escapes_application_profile_setting_with_comma(self):
        """profile.settings keys/values with commas must be CSV-quoted in the Settings section."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=[
                Sample(
                    sample_id="S1",
                    test_id="WGS", test_version="1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        app_profile = ApplicationProfile(
            name="BCLConvertNextera",
            version="1.0.0",
            application_type="BclConvert",
            application_name="BCLConvert",
            settings={"SoftwareVersion": "4.3,injected"},
            data_fields=["Sample_ID", "Index", "Index2"],
            data={},
        )
        tp = TestProfile(
            test_type="WGS",
            test_name="WGS",
            version="1.0.0",
            application_profiles=[
                ApplicationProfileReference(profile_name="BCLConvertNextera", profile_version="1.0.0"),
            ],
        )
        test_profile_repo = _StubTestProfileRepo({"WGS": tp})
        app_profile_repo = _StubAppProfileRepo({("BCLConvertNextera", "1.0.0"): app_profile})

        output = SampleSheetV2Exporter.export(run, test_profile_repo, app_profile_repo)
        # The value contained a comma — must be quoted so it stays a single CSV field.
        assert '"4.3,injected"' in output

    def test_export_empty_run(self):
        """Test exporting run with no samples."""
        run = SequencingRun(
            run_name="Empty",
            run_cycles=RunCycles(151, 151, 10, 10),
        )

        output = _sheet(run)

        # Production writes a section per application the run's samples' tests
        # name, so a run with no samples has none -- and a run with no samples
        # is one Mark Ready refuses (prerequisite_no_samples). What must hold
        # is that the writer does not fall over: the run-level sections are
        # there and nothing else is.
        assert "[Header]" in output and "[Reads]" in output
        assert "[Cloud_Settings]" in output and "[Cloud_Data]" in output
        assert "[BCLConvert_" not in output

    def test_export_miseq_platform(self):
        """Test export for MiSeq i100 platform."""
        run = SequencingRun(
            run_name="MiSeq Run",
            instrument_platform=InstrumentPlatform.MISEQ_I100,
            flowcell_type="25M",
            run_cycles=RunCycles(150, 150, 10, 10),
        )

        output = _sheet(run)

        # samplesheet_name for MiSeq i100 is "MiSeqi100Series"
        assert "InstrumentPlatform,MiSeqi100Series" in output

    def test_export_novaseq_x_i5_forward(self):
        """NovaSeq X: BCL Convert expects i5 in forward orientation."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        output = _sheet(run)
        # i5 should be forward (as stored) for NovaSeq X
        assert "S1,ATTACTCG,TATAGCCT," in output

    def test_export_novaseq_6000_i5_reverse_complement(self):
        """NovaSeq 6000: BCL Convert expects i5 reverse-complemented."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_6000,
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        output = _sheet(run)
        # TATAGCCT reverse-complemented is AGGCTATA
        assert "S1,ATTACTCG,AGGCTATA" in output
        # Check BCLConvert_Data section only (not Cloud_Data where forward i5 appears in LibraryName)
        bclconvert_data = output.split("[BCLConvert_Data]")[1].split("[Cloud_")[0]
        assert "TATAGCCT" not in bclconvert_data
        # The i5s are not forward, so the header does not say so.
        assert "IndexOrientation,Forward" not in output

    def test_export_nextseq_500_i5_reverse_complement(self):
        """NextSeq 500/550: BCL Convert expects i5 reverse-complemented."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NEXTSEQ_500_550,
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        output = _sheet(run)
        # TATAGCCT reverse-complemented is AGGCTATA
        assert "S1,ATTACTCG,AGGCTATA," in output
        # The i5s are not forward, so the header does not say so.
        assert "IndexOrientation,Forward" not in output

    def test_export_miseq_classic_i5_forward(self):
        """MiSeq (classic): BCL Convert expects i5 in forward orientation."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.MISEQ,
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        output = _sheet(run)
        # i5 should be forward for MiSeq
        assert "S1,ATTACTCG,TATAGCCT," in output

    def test_export_miniseq_i5_reverse_complement(self):
        """MiniSeq: BCL Convert expects i5 reverse-complemented."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.MINISEQ,
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="p1", name="p1",
                        index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                        index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                    ),
                ),
            ],
        )
        output = _sheet(run)
        # TATAGCCT reverse-complemented is AGGCTATA
        assert "S1,ATTACTCG,AGGCTATA," in output
        # The i5s are not forward, so the header does not say so.
        assert "IndexOrientation,Forward" not in output


def _plain_bclconvert(lane: bool = False) -> ApplicationProfile:
    """A BCLConvert profile a test lists beside another application's profile:
    every test needs one (spec 2026-10-05 group A3, §1)."""
    fields = ["Sample_ID", "Lane", "Index", "Index2"] if lane else ["Sample_ID", "Index", "Index2"]
    return ApplicationProfile(
        name="PlainBCLConvert", version="1.0.0", application_type="Dragen",
        application_name="BCLConvert", settings={}, data={}, data_fields=fields,
    )


class TestApplicationSectionsAcrossTestProfiles:
    """When two TestProfiles reference the same ApplicationProfile, samples from
    every referencing test_id must appear in that profile's data section.

    Without this guarantee, the exporter writes the section once with only the
    first test_id's samples and silently drops the rest — they never reach the
    sequencer's demultiplexer.
    """

    def _make_app_profile(self):
        return ApplicationProfile(
            name="BCLConvertNextera",
            version="1.0.0",
            application_type="BclConvert",
            application_name="BCLConvert",
            settings={"SoftwareVersion": "4.3.6"},
            data_fields=["Sample_ID", "Index", "Index2"],
            data={},
        )

    def _make_test_profile(self, test_type):
        return TestProfile(
            test_type=test_type,
            test_name=test_type,
            version="1.0.0",
            application_profiles=[
                ApplicationProfileReference(
                    profile_name="BCLConvertNextera",
                    profile_version="1.0.0",
                ),
            ],
        )

    def _make_sample(self, sample_id, test_id, i7, i5):
        return Sample(
            sample_id=sample_id,
            test_id=test_id, test_version="1",
            index_pair=IndexPair(
                id=f"pair_{sample_id}",
                name=f"pair_{sample_id}",
                index1=Index(name=f"i7_{sample_id}", sequence=i7, index_type=IndexType.I7),
                index2=Index(name=f"i5_{sample_id}", sequence=i5, index_type=IndexType.I5),
            ),
        )

    @staticmethod
    def _extract_section(output: str, section_name: str) -> str:
        """Return the body of [section_name] (everything until the next [Section] or EOF)."""
        marker = f"[{section_name}]"
        start = output.index(marker) + len(marker)
        tail = output[start:]
        # Section ends at the next "[...]" header
        next_idx = tail.find("\n[")
        return tail if next_idx == -1 else tail[:next_idx]

    def test_shared_app_profile_includes_samples_from_every_test_id(self):
        """A sample whose test_id resolves to an already-emitted ApplicationProfile must still appear in that profile's data section."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=[
                self._make_sample("S_WGS", "WGS", "ATTACTCG", "TATAGCCT"),
                self._make_sample("S_RNA", "RNA", "TCCGGAGA", "ATAGAGGC"),
            ],
        )
        app_profile = self._make_app_profile()
        test_profile_repo = _StubTestProfileRepo({
            "WGS": self._make_test_profile("WGS"),
            "RNA": self._make_test_profile("RNA"),
        })
        app_profile_repo = _StubAppProfileRepo({
            ("BCLConvertNextera", "1.0.0"): app_profile,
        })

        output = SampleSheetV2Exporter.export(run, test_profile_repo, app_profile_repo)
        # Pin the assertions to BCLConvert_Data — both samples also legitimately
        # appear in Cloud_Data, so a global `in output` check would not catch the bug.
        bcl_data = self._extract_section(output, "BCLConvert_Data")
        assert "S_WGS" in bcl_data
        assert "S_RNA" in bcl_data

    def test_shared_app_profile_section_written_only_once(self):
        """The shared section must not be duplicated (header line appears once)."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=[
                self._make_sample("S_WGS", "WGS", "ATTACTCG", "TATAGCCT"),
                self._make_sample("S_RNA", "RNA", "TCCGGAGA", "ATAGAGGC"),
            ],
        )
        app_profile = self._make_app_profile()
        test_profile_repo = _StubTestProfileRepo({
            "WGS": self._make_test_profile("WGS"),
            "RNA": self._make_test_profile("RNA"),
        })
        app_profile_repo = _StubAppProfileRepo({
            ("BCLConvertNextera", "1.0.0"): app_profile,
        })

        output = SampleSheetV2Exporter.export(run, test_profile_repo, app_profile_repo)

        assert output.count("[BCLConvert_Data]") == 1
        assert output.count("[BCLConvert_Settings]") == 1

    def test_single_index_sample_override_cycles_on_profile_export_path(self):
        """The production (profile-driven) export path must compute OverrideCycles
        for a single-index sample (index1 only, no index_pair, no explicit
        override) — not emit a blank cell, which would misroute its reads."""
        app_profile = ApplicationProfile(
            name="BCLConvertNextera",
            version="1.0.0",
            application_type="BclConvert",
            application_name="BCLConvert",
            settings={"SoftwareVersion": "4.3.6"},
            data_fields=["Sample_ID", "Index", "OverrideCycles"],
            data={},
        )
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=[Sample(sample_id="S_SINGLE", test_id="WGS", test_version="1", index1=Index(
                name="i7", sequence="ATTACTCG", index_type=IndexType.I7))],
        )
        test_profile_repo = _StubTestProfileRepo({"WGS": self._make_test_profile("WGS")})
        app_profile_repo = _StubAppProfileRepo({("BCLConvertNextera", "1.0.0"): app_profile})

        output = SampleSheetV2Exporter.export(run, test_profile_repo, app_profile_repo)
        # index1 8bp over 8 index1 cycles -> I8; absent index2 over 8 -> N8.
        # The single-index sample's OverrideCycles cell must be computed, not blank.
        assert "S_SINGLE,ATTACTCG,Y151;I8;N8;Y151" in output


SHIPPED_BCLCONVERT_PROFILE = (
    Path(__file__).resolve().parents[2]
    / "config" / "profiles" / "application_profiles" / "dragen" / "BCLConvertNextera.yaml"
)


class TestProfileDrivenBclConvertData:
    """The profile-driven [BCLConvert_Data] section must match what BCL Convert
    expects: one row per (sample, lane), and the column names the profile's
    Translate mapping declares (e.g. IndexI7 -> Index).

    A multi-lane sample written with only its first lane sends its reads from
    the other lanes to Undetermined. An 'IndexI7' header is not a column BCL
    Convert recognises, so the sheet is rejected or demultiplexed without indexes.
    """

    def _make_sample(self, sample_id, lanes):
        return Sample(
            sample_id=sample_id,
            test_id="WGS", test_version="1",
            lanes=lanes,
            index_pair=IndexPair(
                id=f"pair_{sample_id}",
                name=f"pair_{sample_id}",
                index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
            ),
        )

    def _make_app_profile(self, data_fields, translate=None):
        return ApplicationProfile(
            name="BCLConvertNextera",
            version="1.0.0",
            application_type="Dragen",
            application_name="BCLConvert",
            settings={"SoftwareVersion": "4.3.6"},
            data_fields=data_fields,
            data={},
            translate=translate or {},
        )

    def _export(self, app_profile, samples, section="BCLConvert_Data"):
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=samples,
        )
        profiles = [app_profile] if app_profile.application_name == "BCLConvert" else [
            _plain_bclconvert(lane=True), app_profile]
        test_profile_repo = _StubTestProfileRepo({
            "WGS": TestProfile(
                test_type="WGS",
                test_name="WGS",
                version="1.0.0",
                application_profiles=[
                    ApplicationProfileReference(profile_name=p.name, profile_version=p.version)
                    for p in profiles
                ],
            ),
        })
        app_profile_repo = _StubAppProfileRepo({(p.name, p.version): p for p in profiles})
        output = SampleSheetV2Exporter.export(run, test_profile_repo, app_profile_repo)
        return TestApplicationSectionsAcrossTestProfiles._extract_section(
            output, section
        ).strip().splitlines()

    def test_multi_lane_sample_gets_one_row_per_lane(self):
        profile = self._make_app_profile(["Sample_ID", "Lane", "Index", "Index2"])
        lines = self._export(profile, [self._make_sample("S1", [1, 2])])
        assert lines[1:] == [
            "S1,1,ATTACTCG,TATAGCCT",
            "S1,2,ATTACTCG,TATAGCCT",
        ]

    def test_sample_without_lanes_is_refused_with_a_lane_column(self):
        # Its Lane cell would be empty (spec 2026-10-05 group A3, §1).
        profile = self._make_app_profile(["Sample_ID", "Lane", "Index", "Index2"])
        with pytest.raises(ValueError, match="have no lanes picked"):
            self._export(profile, [self._make_sample("S1", [])])

    def test_lanes_do_not_duplicate_rows_when_profile_has_no_lane_column(self):
        # On every lane of the flow cell: no Lane column is needed.
        profile = self._make_app_profile(["Sample_ID", "Index", "Index2"])
        lines = self._export(profile, [self._make_sample("S1", list(range(1, 9)))])
        assert lines[1:] == ["S1,ATTACTCG,TATAGCCT"]

    def test_header_uses_translated_column_names(self):
        profile = self._make_app_profile(
            ["Sample_ID", "Lane", "IndexI7", "IndexI5"],
            translate={"IndexI7": "Index", "IndexI5": "Index2"},
        )
        lines = self._export(profile, [self._make_sample("S1", [1])])
        assert lines == [
            "Sample_ID,Lane,Index,Index2",
            "S1,1,ATTACTCG,TATAGCCT",
        ]

    def test_translated_field_gets_value_of_its_target_column(self):
        # A field renamed to a real BCL Convert column must be filled like
        # that column — a Sample_ID header over blank cells, or a Lane header
        # without per-lane rows, would be worse than no translation at all.
        profile = self._make_app_profile(
            ["SampleID", "LaneNo", "Index", "Index2"],
            translate={"SampleID": "Sample_ID", "LaneNo": "Lane"},
        )
        lines = self._export(profile, [self._make_sample("S1", [1, 2])])
        assert lines == [
            "Sample_ID,Lane,Index,Index2",
            "S1,1,ATTACTCG,TATAGCCT",
            "S1,2,ATTACTCG,TATAGCCT",
        ]

    def test_profile_with_empty_translate_key_exports(self):
        # A YAML "Translate:" key with no entries loads as None.
        data = yaml.safe_load(SHIPPED_BCLCONVERT_PROFILE.read_text())
        data["DataFields"] = ["Sample_ID", "Lane", "Index", "Index2"]
        data["Translate"] = None
        profile = ApplicationProfile.from_yaml(data, "test.yaml")
        lines = self._export(profile, [self._make_sample("S1", [1])])
        assert lines == ["Sample_ID,Lane,Index,Index2", "S1,1,ATTACTCG,TATAGCCT"]

    def test_non_bclconvert_section_keeps_one_row_per_sample(self):
        # Per-lane rows are a demultiplexing concept; other application
        # sections keep their previous single row (first lane).
        profile = ApplicationProfile(
            name="GermlineWGS",
            version="1.0.0",
            application_type="Dragen",
            application_name="DragenGermline",
            data_fields=["Sample_ID", "Lane"],
            data={},
        )
        lines = self._export(
            profile, [self._make_sample("S1", [1, 2])], section="DragenGermline_Data"
        )
        assert lines == ["Sample_ID,Lane", "S1,1"]

    def test_shipped_bclconvert_nextera_profile_exports_valid_data_section(self):
        profile = ApplicationProfile.from_yaml(
            yaml.safe_load(SHIPPED_BCLCONVERT_PROFILE.read_text()),
            str(SHIPPED_BCLCONVERT_PROFILE),
        )
        lines = self._export(profile, [self._make_sample("S1", [1, 2])])
        header = lines[0].split(",")
        assert header[:4] == ["Sample_ID", "Lane", "Index", "Index2"]
        assert "IndexI7" not in header
        assert "IndexI5" not in header
        rows = [line.split(",") for line in lines[1:]]
        assert [r[:4] for r in rows] == [
            ["S1", "1", "ATTACTCG", "TATAGCCT"],
            ["S1", "2", "ATTACTCG", "TATAGCCT"],
        ]


class TestSampleIdentifiersWrittenExactly:
    """A sample name made only of letters, digits, '-' and '_' is valid and
    must reach the sheet exactly as entered. The spreadsheet-formula guard
    used to prefix "'" to a leading '-', so '-S1' became "'-S1": the FASTQ
    and LIMS names no longer matched the approved sample. Such a name cannot
    carry a formula payload, so it needs no guard; other text keeps it."""

    def _run(self, sample_id="-S1", analysis=None):
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=[Sample(
                sample_id=sample_id,
                test_id="WGS", test_version="1",
                index_pair=IndexPair(
                    id="p1", name="p1",
                    index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                    index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                ),
            )],
        )
        if analysis:
            run.analyses.append(analysis)
        return run

    def _section(self, output, name):
        return TestApplicationSectionsAcrossTestProfiles._extract_section(output, name)

    def test_leading_dash_kept_in_bclconvert_data(self):
        output = _sheet(self._run())
        assert "\n-S1,ATTACTCG,TATAGCCT" in self._section(output, "BCLConvert_Data")

    def test_leading_dash_kept_in_cloud_data(self):
        output = _sheet(self._run())
        cloud = self._section(output, "Cloud_Data")
        assert "\n-S1," in cloud
        assert ",-S1_ATTACTCG_TATAGCCT" in cloud

    def test_leading_dash_kept_in_profile_data_section(self):
        profile = ApplicationProfile(
            name="BCLConvertNextera", version="1.0.0",
            application_type="Dragen", application_name="BCLConvert",
            data_fields=["Sample_ID", "Index", "Index2"], data={},
        )
        test_profile_repo = _StubTestProfileRepo({"WGS": TestProfile(
            test_type="WGS", test_name="WGS", version="1.0.0",
            application_profiles=[ApplicationProfileReference(
                profile_name="BCLConvertNextera", profile_version="1.0.0")],
        )})
        app_profile_repo = _StubAppProfileRepo({("BCLConvertNextera", "1.0.0"): profile})
        output = SampleSheetV2Exporter.export(self._run(), test_profile_repo, app_profile_repo)
        assert "\n-S1,ATTACTCG" in self._section(output, "BCLConvert_Data")

    def test_leading_dash_kept_in_dragen_data(self):
        analysis = Analysis(
            name="Germline", analysis_type=AnalysisType.DRAGEN_ONBOARD,
            dragen_pipeline=DRAGENPipeline.GERMLINE, reference_genome="hg38",
            sample_ids=["-S1"],
        )
        output = _sheet(self._run(analysis=analysis))
        assert "\n-S1" in self._section(output, "DragenGermline_Data")

    def test_formula_like_text_still_guarded(self):
        # Not a valid sample name: validation blocks it, and the sheet keeps
        # the formula guard in case it is ever opened in a spreadsheet.
        output = _sheet(self._run(sample_id="=1+2"))
        assert "\n'=1+2," in self._section(output, "BCLConvert_Data")

    def test_leading_dash_run_name_kept_in_header_and_cloud_project(self):
        run = self._run()
        run.run_name = "-Run1"
        output = _sheet(run)
        assert "\nRunName,-Run1\n" in output
        assert "\n-S1,-Run1," in self._section(output, "Cloud_Data")


class TestSheetTextGuards:
    """The v2 writer refuses text it cannot make safe (audit 2026-09 N-10,
    N-11, N-12). Mark Ready then fails and the run stays Draft."""

    @pytest.mark.parametrize("char", [
        "\x00", "\x0b", "\x0c", "\x1f", "\x7f", "\x85", "\u2028", "\u2029",
    ])
    def test_escape_csv_refuses_hidden_character(self, char):
        with pytest.raises(ValueError, match=f"U\\+{ord(char):04X}"):
            SampleSheetV2Exporter._escape_csv(f"N{char}X")

    def test_escape_csv_error_does_not_contain_the_text(self):
        with pytest.raises(ValueError) as exc:
            SampleSheetV2Exporter._escape_csv("Patient-Name\x00X")
        assert "Patient-Name" not in str(exc.value)

    def test_escape_csv_keeps_its_quoting_and_formula_guard(self):
        assert SampleSheetV2Exporter._escape_csv("a,b") == '"a,b"'
        assert SampleSheetV2Exporter._escape_csv('a"b') == '"a""b"'
        assert SampleSheetV2Exporter._escape_csv("a\nb") == '"a\nb"'
        assert SampleSheetV2Exporter._escape_csv("\tx") == "'\tx"
        assert SampleSheetV2Exporter._escape_csv("Åsa Öberg") == "Åsa Öberg"

    def test_identifier_with_hidden_character_is_refused(self):
        with pytest.raises(ValueError):
            SampleSheetV2Exporter._escape_identifier("S\x001")

    def test_bad_samplesheet_name_is_refused(self, sample_run, monkeypatch):
        monkeypatch.setattr(
            "seqsetup.services.samplesheet_v2_exporter.get_samplesheet_platform_name",
            lambda platform: "NovaSeqXSeries\n[Cloud_Data]",
        )
        with pytest.raises(ValueError, match="sample sheet name"):
            _sheet(sample_run)

    def test_bad_software_version_is_refused(self, sample_run):
        """The version comes from the BCLConvert profile's own Settings (the
        writer this replaced read it from the instrument settings instead), so
        the guard that holds is the one on a profile value: a line break in it
        would start a new line in the sheet."""
        with pytest.raises(ValueError, match="Hidden character"):
            _sheet(sample_run, settings={"SoftwareVersion": "4.3.6\n[Junk]"})

    def test_bad_application_name_is_refused(self):
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=[Sample(
                sample_id="S1",
                test_id="WGS", test_version="1",
                index_pair=IndexPair(
                    id="p1", name="p1",
                    index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                    index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
                ),
            )],
        )
        app_profile = ApplicationProfile(
            name="Bad", version="1.0.0", application_type="Custom",
            application_name="BCLConvert]\n[Junk",
            settings={}, data_fields=["Sample_ID"], data={},
        )
        bcl = _plain_bclconvert()
        tp = TestProfile(
            test_type="WGS", test_name="WGS", version="1.0.0",
            application_profiles=[
                ApplicationProfileReference(profile_name=bcl.name, profile_version=bcl.version),
                ApplicationProfileReference(profile_name="Bad", profile_version="1.0.0"),
            ],
        )

        with pytest.raises(ValueError, match="ApplicationName"):
            SampleSheetV2Exporter.export(
                run,
                _StubTestProfileRepo({"WGS": tp}),
                _StubAppProfileRepo({("Bad", "1.0.0"): app_profile,
                                     (bcl.name, bcl.version): bcl}),
            )

    @pytest.mark.parametrize("value", [4.3, 4.10, 7, True])
    def test_non_string_config_value_is_refused(self, value):
        """An unquoted YAML number (e.g. software_version: 4.10) is a float,
        and str() would write 4.1. Refuse it rather than guess."""
        with pytest.raises(ValueError, match="cannot be written"):
            SampleSheetV2Exporter._require_plain(value, PLAIN_VERSION_RE, "v")

    def test_plain_names_are_written_unchanged(self, sample_run):
        output = _sheet(sample_run)

        assert "InstrumentPlatform,NovaSeqXSeries" in output
        assert "SoftwareVersion,4.3.6" in output


def _export_with_profile(settings, data, data_fields, translate, **sample_fields):
    """Export one sample through a profile-driven BCLConvert section. The
    sample has an i7 when the profile writes an Index column and an i5 when
    it writes Index2, so the sheet plan's column rule holds (spec 2026-10-05
    group A3, §1) and the writer's own checks are what a test reaches."""
    columns = [(translate or {}).get(f, f) for f in (data_fields or list((data or {}).keys()))]
    i7 = Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7)
    i5 = Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5)
    if "Index2" in columns:
        sample_fields["index_pair"] = IndexPair(id="p1", name="p1", index1=i7, index2=i5)
    elif "Index" in columns:
        sample_fields["index1"] = i7
    run = SequencingRun(
        instrument_platform=InstrumentPlatform.NOVASEQ_X,
        flowcell_type="10B",
        run_cycles=RunCycles(151, 151, 8, 8),
        samples=[Sample(sample_id="S1", test_id="WGS", test_version="1", **sample_fields)],
    )
    app_profile = ApplicationProfile(
        name="P", version="1.0.0", application_type="Custom",
        application_name="BCLConvert",
        settings=settings, data_fields=data_fields, data=data, translate=translate,
    )
    tp = TestProfile(
        test_type="WGS", test_name="WGS", version="1.0.0",
        application_profiles=[ApplicationProfileReference(profile_name="P", profile_version="1.0.0")],
    )
    return SampleSheetV2Exporter.export(
        run,
        _StubTestProfileRepo({"WGS": tp}),
        _StubAppProfileRepo({("P", "1.0.0"): app_profile}),
    )


class TestProfileCellGuard:
    """Cells taken from an application profile refuse every hidden character,
    line breaks and tab included: quoting a line break still leaves a new line
    for a line-oriented reader."""

    FIELDS = ["Sample_ID", "Index", "Index2", "Extra"]

    @pytest.mark.parametrize("settings,data,fields,translate", [
        pytest.param({"SoftwareVersion": "4.3.6\n[Junk]"}, {"Extra": "x"}, FIELDS, {}, id="setting-value"),
        pytest.param({}, {"Extra": "x\ny"}, FIELDS, {}, id="data-default"),
    ])
    def test_line_break_in_profile_cell_is_refused(self, settings, data, fields, translate):
        with pytest.raises(ValueError, match="U\\+000A"):
            _export_with_profile(settings, data, fields, translate)

    def test_line_break_in_mismatch_default_is_refused(self):
        """The profile's BarcodeMismatches default is used when the sample
        has no value of its own."""
        with pytest.raises(ValueError, match="U\\+000A"):
            _export_with_profile(
                {}, {"BarcodeMismatchesIndex1": "1\n"}, ["Sample_ID", "Index", "Index2",
                                                    "BarcodeMismatchesIndex1"], {},
                barcode_mismatches_index1=None,
            )

    def test_tab_in_profile_cell_is_refused(self):
        with pytest.raises(ValueError, match="U\\+0009"):
            _export_with_profile({}, {"Extra": "x\ty"}, self.FIELDS, {})

    def test_plain_profile_cells_are_written(self):
        output = _export_with_profile(
            {"SoftwareVersion": "4.3.6"}, {"Extra": "x,y"}, self.FIELDS, {}
        )

        assert "SoftwareVersion,4.3.6" in output.split("\n")
        assert "Sample_ID,Index,Index2,Extra" in output.split("\n")
        assert 'S1,ATTACTCG,TATAGCCT,"x,y"' in output.split("\n")


class TestProfileNameGuard:
    """Setting names and column names start a line or name a column, and
    quoting cannot stop '[BCLConvert_Data]' from starting a new section.
    They are written only if made of letters, digits, '_' and '-'."""

    FIELDS = ["Sample_ID", "Index", "Index2", "Extra"]

    @pytest.mark.parametrize("key", ["[BCLConvert_Data]", "Soft\nware", "a,b", 7])
    def test_non_plain_setting_name_is_refused(self, key):
        with pytest.raises(ValueError, match="Setting name"):
            _export_with_profile({key: "x"}, {"Extra": "x"}, self.FIELDS, {})

    @pytest.mark.parametrize("fields,translate", [
        pytest.param(["Sample_ID", "Ex tra"], {}, id="datafields"),
        pytest.param(FIELDS, {"Extra": "[Junk]"}, id="translate"),
        pytest.param(FIELDS, {"Extra": "Ex\ntra"}, id="translate-line-break"),
    ])
    def test_non_plain_column_name_is_refused(self, fields, translate):
        with pytest.raises(ValueError, match="Column name"):
            _export_with_profile({}, {"Extra": "x", "Ex tra": "x"}, fields, translate)

    def test_plain_names_are_written(self):
        output = _export_with_profile(
            {"Adapter_Read-1": "x"}, {"Extra": "x"}, self.FIELDS, {"Extra": "My_Extra"}
        )

        assert "Adapter_Read-1,x" in output.split("\n")
        assert "Sample_ID,Index,Index2,My_Extra" in output.split("\n")


class TestProfileValueBracketGuard:
    """A profile value is written as a cell. First on its line (a data
    default in the first column), a value starting with '[' would start a
    new section, so it is refused wherever it is written."""

    @pytest.mark.parametrize("value", ["[BCLConvert_Settings]", " [Junk]"])
    def test_data_default_starting_a_section_is_refused(self, value):
        with pytest.raises(ValueError, match="starting with"):
            _export_with_profile({}, {"Extra": value}, ["Extra", "Sample_ID"], {})

    def test_setting_value_starting_a_section_is_refused(self):
        with pytest.raises(ValueError, match="starting with"):
            _export_with_profile({"SoftwareVersion": "[Junk]"}, {}, ["Sample_ID"], {})

    def test_mismatch_default_starting_a_section_is_refused(self):
        with pytest.raises(ValueError, match="starting with"):
            _export_with_profile(
                {}, {"BarcodeMismatchesIndex1": "[1"}, ["BarcodeMismatchesIndex1", "Sample_ID", "Index",
                                                    "Index2"], {},
                barcode_mismatches_index1=None,
            )

    def test_bracket_inside_a_value_is_written(self):
        output = _export_with_profile({}, {"Extra": "a[b]"}, ["Extra", "Sample_ID"], {})

        assert "a[b],S1" in output.split("\n")


_SHIPPED_PROFILES = sorted(
    (Path(__file__).parents[2] / "config" / "profiles" / "application_profiles").rglob("*.yaml")
)


@pytest.mark.parametrize("path", _SHIPPED_PROFILES, ids=lambda p: p.name)
def test_shipped_application_profiles_export(path):
    """Every shipped profile passes the writer's rules too, not only the
    sync's: a writer rule stricter than the sync would stop Mark Ready."""
    profile = ApplicationProfile.from_yaml(yaml.safe_load(path.read_text()), path.name)
    run = SequencingRun(
        instrument_platform=InstrumentPlatform.NOVASEQ_X,
        flowcell_type="10B",
        run_cycles=RunCycles(151, 151, 8, 8),
        samples=[Sample(
            sample_id="S1",
            test_id="WGS", test_version="1",
            lanes=[1, 2],
            index_pair=IndexPair(
                id="p1", name="p1",
                index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
            ),
        )],
    )
    profiles = [profile] if profile.application_name == "BCLConvert" else [
        _plain_bclconvert(lane=True), profile]
    tp = TestProfile(
        test_type="WGS", test_name="WGS", version="1.0.0",
        application_profiles=[ApplicationProfileReference(
            profile_name=p.name, profile_version=p.version) for p in profiles],
    )

    output = SampleSheetV2Exporter.export(
        run,
        _StubTestProfileRepo({"WGS": tp}),
        _StubAppProfileRepo({(p.name, p.version): p for p in profiles}),
    )

    assert f"[{profile.application_name}_Settings]" in output.split("\n")
    assert f"[{profile.application_name}_Data]" in output.split("\n")


def test_shipped_application_profiles_are_found_for_export():
    assert len(_SHIPPED_PROFILES) >= 6


class TestInvisibleCharacters:
    """The v2 writer refuses a zero-width space like any hidden character. It
    writes no sample name: the run name reaches [Header], and each sample ID
    reaches [Cloud_Data] (spec 2026-09-29 Sample Sheet follow-ups, §3)."""

    def test_zero_width_space_in_run_name_is_refused(self, sample_run):
        sample_run.run_name = "Run​1"

        with pytest.raises(ValueError, match="U\\+200B"):
            _sheet(sample_run)

    def test_zero_width_space_in_cloud_data_is_refused(self, sample_run):
        sample_run.samples[0].sample_id = "S​1"

        with pytest.raises(ValueError, match="U\\+200B"):
            SampleSheetV2Exporter._write_cloud_sections(StringIO(), sample_run)


def _export_stored_profile(profile) -> str:
    """Export one indexed sample (test WGS) through ``profile``."""
    run = SequencingRun(
        instrument_platform=InstrumentPlatform.NOVASEQ_X,
        flowcell_type="10B",
        run_cycles=RunCycles(151, 151, 8, 8),
        samples=[Sample(
            sample_id="S1",
            test_id="WGS", test_version="1",
            index_pair=IndexPair(
                id="p1", name="p1",
                index1=Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7),
                index2=Index(name="i5", sequence="TATAGCCT", index_type=IndexType.I5),
            ),
        )],
    )
    profiles = [profile] if profile.application_name == "BCLConvert" else [
        _plain_bclconvert(), profile]
    tp = TestProfile(
        test_type="WGS", test_name="WGS", version="1.0.0",
        application_profiles=[ApplicationProfileReference(
            profile_name=p.name, profile_version=p.version) for p in profiles],
    )
    return SampleSheetV2Exporter.export(
        run,
        _StubTestProfileRepo({"WGS": tp}),
        _StubAppProfileRepo({(p.name, p.version): p for p in profiles}),
    )


class TestEmptyProfileSections:
    """A profile stored with an empty Settings: (None) stopped Mark Ready with
    None.items(); it now writes an empty section (spec 2026-09-29 Sample
    Sheet follow-ups, §1)."""

    def test_stored_profile_with_empty_sections_exports(self):
        profile = ApplicationProfile.from_dict({
            "_id": "p1", "name": "P", "version": "1.0.0", "application_type": "Dragen",
            "application_name": "DragenGermline", "settings": None, "data": None,
            "data_fields": ["Sample_ID"], "translate": None,
        })

        output = _export_stored_profile(profile)

        assert "[DragenGermline_Settings]\n\n[DragenGermline_Data]\nSample_ID\nS1\n" in output


class TestProfileSafetyNet:
    """A profile already in the database is checked again by the writer,
    which raises rather than write what the sync now refuses. These profiles
    are built directly, not through the sync check (spec 2026-09-29 Sample
    Sheet follow-ups, §1)."""

    FIELDS = ["Sample_ID", "Index", "Index2", "Extra"]
    WRONG_KIND = [
        pytest.param(4.1, id="decimal"),
        pytest.param(None, id="empty"),
        pytest.param({"SoftwareVersion": "4.10"}, id="mapping"),
        pytest.param(["a"], id="list"),
        # Astra plan review P1: a date, bytes or a set was written in
        # Python's own form (b'4.10').
        pytest.param(yaml.safe_load("2024-01-01"), id="date"),
        pytest.param(yaml.safe_load("2024-01-01T10:00:00Z"), id="timestamp"),
        pytest.param(b"4.10", id="bytes"),
        pytest.param({"a"}, id="set"),
    ]
    KIND_ERROR = "A profile value must be text, a whole number or true/false"

    @pytest.mark.parametrize("value", WRONG_KIND)
    def test_setting_value_of_the_wrong_kind_is_refused(self, value):
        with pytest.raises(ValueError, match=self.KIND_ERROR):
            _export_with_profile({"ExtraSetting": value}, {"Extra": "x"}, self.FIELDS, {})

    @pytest.mark.parametrize("value", WRONG_KIND)
    def test_data_default_of_the_wrong_kind_is_refused(self, value):
        with pytest.raises(ValueError, match=self.KIND_ERROR):
            _export_with_profile({}, {"Extra": value}, self.FIELDS, {})

    @pytest.mark.parametrize("value", [
        pytest.param(3, id="3"),
        pytest.param("3", id="text-3"),
        pytest.param(True, id="true"),
        pytest.param("na", id="na"),
        pytest.param("", id="blank"),
    ])
    def test_setting_mismatch_outside_0_to_2_is_refused(self, value):
        with pytest.raises(
            ValueError, match="BarcodeMismatchesIndex1 in the profile's Settings must be 0, 1 or 2"
        ):
            _export_with_profile({"BarcodeMismatchesIndex1": value}, {}, ["Sample_ID", "Index", "Index2"],
                                 {})

    @pytest.mark.parametrize("value", [
        pytest.param(3, id="3"),
        pytest.param("3", id="text-3"),
        pytest.param(True, id="true"),
        pytest.param("NA", id="upper-NA"),
    ])
    def test_data_mismatch_default_outside_the_allowed_values_is_refused(self, value):
        # The sample's own value must be None, or the default is never used
        # (a new sample's own value is 1).
        with pytest.raises(
            ValueError,
            match="BarcodeMismatchesIndex2 in the profile's Data must be 0, 1, 2, blank or na",
        ):
            _export_with_profile(
                {}, {"BarcodeMismatchesIndex2": value},
                ["Sample_ID", "Index", "Index2", "BarcodeMismatchesIndex2"], {},
                barcode_mismatches_index2=None,
            )

    def test_a_translated_mismatch_default_is_checked(self):
        with pytest.raises(ValueError, match="BarcodeMismatchesIndex1 in the profile's Data"):
            _export_with_profile(
                {}, {"Mm1": 3}, ["Sample_ID", "Index", "Index2", "Mm1"], {"Mm1": "BarcodeMismatchesIndex1"},
                barcode_mismatches_index1=None,
            )

    def test_na_default_is_written(self):
        output = _export_with_profile(
            {}, {"BarcodeMismatchesIndex2": "na"}, ["Sample_ID", "BarcodeMismatchesIndex2"], {},
            barcode_mismatches_index2=None,
        )

        assert "S1,na" in output.split("\n")

    def test_the_samples_own_value_is_written(self):
        # Decision 5: the default is checked only where it is used.
        output = _export_with_profile(
            {}, {"BarcodeMismatchesIndex1": 3}, ["Sample_ID", "Index", "Index2",
                                                   "BarcodeMismatchesIndex1"],
            {}, barcode_mismatches_index1=2,
        )

        assert "S1,ATTACTCG,TATAGCCT,2" in output.split("\n")

    @pytest.mark.parametrize("fields,data,translate", [
        pytest.param([], {}, {}, id="no-columns"),
        pytest.param(["Extra"], {"Sample_ID": ""}, {}, id="datafields-without-sample-id"),
        pytest.param(["Sample_ID"], {}, {"Sample_ID": "Name"}, id="renamed-by-translate"),
    ])
    def test_data_section_without_sample_id_is_refused(self, fields, data, translate):
        with pytest.raises(ValueError, match="The BCLConvert_Data section has no Sample_ID column"):
            _export_with_profile({}, data, fields, translate)

    def test_whole_numbers_and_true_false_are_written_as_today(self):
        output = _export_with_profile(
            {"Threads": 8, "KeepFastq": True, "BarcodeMismatchesIndex1": 0},
            {"Extra": 2}, self.FIELDS, {},
        )

        lines = output.split("\n")
        assert "Threads,8" in lines
        assert "KeepFastq,True" in lines
        assert "BarcodeMismatchesIndex1,0" in lines
        assert "S1,ATTACTCG,TATAGCCT,2" in lines
