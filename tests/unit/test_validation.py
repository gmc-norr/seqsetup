"""Tests for validation service."""

from seqsetup.services.color_analysis_validator import ColorAnalysisValidator
from seqsetup.services.index_collision_validator import IndexCollisionValidator

import pytest

from seqsetup.models.index import Index, IndexPair, IndexType
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import (
    InstrumentPlatform,
    RunCycles,
    SequencingRun,
)
from seqsetup.services.validation import ValidationService
from seqsetup.services.validation_utils import hamming_distance, reverse_complement


class TestHammingDistance:
    """Tests for Hamming distance calculation."""

    def test_identical_sequences(self):
        """Identical sequences have distance 0."""
        dist = hamming_distance("ATCGATCG", "ATCGATCG")
        assert dist == 0

    def test_one_mismatch(self):
        """Single mismatch gives distance 1."""
        dist = hamming_distance("ATCGATCG", "ATCGATCC")
        assert dist == 1

    def test_two_mismatches(self):
        """Two mismatches gives distance 2."""
        dist = hamming_distance("ATCGATCG", "ATCGATTC")
        assert dist == 2

    def test_all_different(self):
        """All positions different."""
        dist = hamming_distance("AAAA", "TTTT")
        assert dist == 4

    def test_different_lengths_seq2_longer(self):
        """Different length sequences compare only up to shorter length."""
        dist = hamming_distance("ATCG", "ATCGAA")
        assert dist == 0  # 0 mismatches in 4-char overlap

    def test_different_lengths_seq1_longer(self):
        """Different length where seq1 is longer."""
        dist = hamming_distance("ATCGAA", "ATCG")
        assert dist == 0  # 0 mismatches in 4-char overlap

    def test_different_lengths_with_mismatches(self):
        """Different lengths with mismatches in overlap."""
        dist = hamming_distance("ATCG", "TTCGAA")
        assert dist == 1  # 1 mismatch in 4-char overlap (A vs T at pos 0)


class TestValidateSampleIds:
    """Tests for duplicate sample ID validation."""

    def test_no_duplicates(self):
        """No errors when all sample IDs are unique."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                Sample(sample_id="S1"),
                Sample(sample_id="S2"),
                Sample(sample_id="S3"),
            ],
        )
        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 0

    def test_with_duplicates(self):
        """Errors reported for duplicate sample IDs."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                Sample(sample_id="S1"),
                Sample(sample_id="S1"),  # Duplicate
                Sample(sample_id="S2"),
            ],
        )
        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 1
        assert "S1" in errors[0]
        assert "2 times" in errors[0]

    def test_multiple_duplicate_groups(self):
        """Multiple different duplicates."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                Sample(sample_id="S1"),
                Sample(sample_id="S1"),  # Duplicate of S1
                Sample(sample_id="S2"),
                Sample(sample_id="S2"),  # Duplicate of S2
                Sample(sample_id="S2"),  # Another S2
            ],
        )
        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 2

    def test_empty_sample_ids_ignored(self):
        """Empty sample IDs are not flagged as duplicates."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                Sample(sample_id=""),
                Sample(sample_id=""),
                Sample(sample_id="S1"),
            ],
        )
        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 0


class TestIndexCollisions:
    """Tests for index collision detection."""

    def _make_sample_with_indexes(
        self, sample_id: str, i7_seq: str, i5_seq: str = "", lanes: list[int] = None
    ) -> Sample:
        """Helper to create a sample with indexes."""
        sample = Sample(
            sample_id=sample_id,
            lanes=lanes or [],
            index_pair=IndexPair(
                id=f"pair_{sample_id}",
                name=f"Pair {sample_id}",
                index1=Index(name=f"i7_{sample_id}", sequence=i7_seq, index_type=IndexType.I7),
                index2=Index(name=f"i5_{sample_id}", sequence=i5_seq, index_type=IndexType.I5)
                if i5_seq
                else None,
            ),
        )
        return sample

    def test_no_collision_different_indexes(self):
        """No collision when indexes are sufficiently different."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            barcode_mismatches_index1=1,
            barcode_mismatches_index2=1,
            samples=[
                self._make_sample_with_indexes("S1", "AAAAAAAA", "CCCCCCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTTTTTT", "GGGGGGGG", lanes=[1]),
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 0

    def test_collision_identical_indexes_i7_only(self):
        """Collision detected for identical i7 indexes when no i5."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "", lanes=[1]),
                self._make_sample_with_indexes("S2", "ATCGATCG", "", lanes=[1]),
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].index_type == "i7"
        assert collisions[0].hamming_distance == 0
        # i7-only threshold: collision if distance <= 2
        assert collisions[0].mismatch_threshold == 2

    def test_collision_combined_identical(self):
        """Collision detected for identical dual-indexed samples."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                self._make_sample_with_indexes("S2", "ATCGATCG", "GCTAGCTA", lanes=[1]),
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].index_type == "i7+i5"
        assert collisions[0].hamming_distance == 0
        # Combined threshold for default m1=m2=1: 2 * (1 + 1) = 4
        assert collisions[0].mismatch_threshold == 4

    def test_collision_combined_within_threshold(self):
        """Collision when combined distance is within 2*(m1+m2)."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "ATCGATCC", "GCTAGCTC", lanes=[1]
                ),  # 1 diff in i7, 1 diff in i5 = 2 combined
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].index_type == "i7+i5"
        assert collisions[0].hamming_distance == 2
        # Combined threshold for default m1=m2=1: 2 * (1 + 1) = 4
        assert collisions[0].mismatch_threshold == 4

    def test_collision_i7_only_within_threshold(self):
        """Collision when i7-only distance <= 2."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "ATCGATCC", "", lanes=[1]
                ),  # 1 diff in i7
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].index_type == "i7"
        assert collisions[0].hamming_distance == 1
        assert collisions[0].mismatch_threshold == 2

    def test_no_collision_i7_only_beyond_threshold(self):
        """No collision when i7-only distance >= 3."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "ATCGAAAA", "", lanes=[1]
                ),  # 3 diff in i7, no i5
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 0

    def test_no_collision_combined_beyond_threshold(self):
        """No collision when combined distance >= 4."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "AAAAATCG", "AAAAGCTA", lanes=[1]
                ),  # 3 diff in i7, 3 diff in i5 = 6 combined
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 0

    def test_no_collision_different_lanes(self):
        """No collision when samples are in different lanes."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            barcode_mismatches_index1=1,
            barcode_mismatches_index2=1,
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "ATCGATCG", "GCTAGCTA", lanes=[2]
                ),  # Same indexes, different lane
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 0

    def test_collision_over_effective_index_cycles_not_full_sequence(self):
        """Two i7 indexes that are identical over the cycles actually READ
        collide at demultiplexing even if their full stored sequences differ.

        Demultiplexing reads only ``index1_cycles`` cycles (the documented
        "read 7bp of a 10bp index" / OverrideCycles I7N3 feature). Two 10bp
        indexes identical in their first 7 bases but differing in the masked
        tail demultiplex to the SAME barcode and MUST be flagged. Comparing
        the full 10bp sequences (distance 3) would wrongly pass them.
        """
        s1 = self._make_sample_with_indexes("PATIENT_A", "AAAAAAAGGT", "", lanes=[1])
        s2 = self._make_sample_with_indexes("PATIENT_B", "AAAAAAACCA", "", lanes=[1])
        s1.index1_cycles = 7  # only 7 of 10 cycles are read
        s2.index1_cycles = 7

        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[s1, s2],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].index_type == "i7"
        # Effective Hamming over the 7 read cycles is 0 (identical barcode).
        assert collisions[0].hamming_distance == 0

    def test_no_collision_when_full_cycles_read_distinguishes(self):
        """The same two indexes do NOT collide when all 10 cycles are read."""
        s1 = self._make_sample_with_indexes("S1", "AAAAAAAGGT", "", lanes=[1])
        s2 = self._make_sample_with_indexes("S2", "AAAAAAACCA", "", lanes=[1])
        # index1_cycles unset → full sequence length (10) is read; distance 3.
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[s1, s2],
        )
        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 0

    def test_collision_empty_lanes_means_all(self):
        """Samples with empty lanes appear in all lanes."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",  # 8 lanes
            samples=[
                self._make_sample_with_indexes(
                    "S1", "ATCGATCG", "", lanes=[]
                ),  # All lanes, i7 only
                self._make_sample_with_indexes(
                    "S2", "ATCGATCG", "", lanes=[3]
                ),  # Lane 3 only, i7 only (identical i7)
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        # Collision in lane 3 for i7 (identical indexes, distance=0)
        assert len(collisions) == 1
        assert collisions[0].lane == 3
        assert collisions[0].index_type == "i7"

    def test_collision_combined_reported_as_single(self):
        """Dual-indexed collision reported as single i7+i5 collision."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "ATCGATCG", "GCTAGCTA", lanes=[1]
                ),  # Both identical
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        # Single combined collision, not two separate i7/i5 collisions
        assert len(collisions) == 1
        assert collisions[0].index_type == "i7+i5"
        assert collisions[0].hamming_distance == 0

    def test_mixed_indexing_uses_i7_only_threshold(self):
        """When one sample lacks i5, uses i7-only threshold."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "ATCGATCG", "", lanes=[1]
                ),  # Same i7, no i5
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        # Uses i7-only threshold since S2 has no i5
        assert len(collisions) == 1
        assert collisions[0].index_type == "i7"
        assert collisions[0].hamming_distance == 0
        assert collisions[0].mismatch_threshold == 2  # i7-only threshold

    def test_combined_threshold_collision_at_distance_4_default(self):
        """At default mismatches=1, combined distance=4 is now a collision.

        Two reads at total distance 4 — e.g. d_i7=2, d_i5=2 — can both fall
        within the m1+m2 mismatch budget and be mis-assigned. The old hardcoded
        threshold (collision iff d<4) silently let this through.
        """
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "AAAGATCG", "AATAGCTA", lanes=[1]
                ),  # i7: pos 1 T→A, pos 2 C→A = 2 diffs; i5: pos 0 G→A, pos 1 C→A = 2 diffs; combined=4
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].hamming_distance == 4
        assert collisions[0].mismatch_threshold == 4

    def test_i7_only_threshold_scales_with_configured_mismatches(self):
        """With per-sample barcode_mismatches_index1=2, an i7 distance of 4 is a collision."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "TAGCATCG", "", lanes=[1]
                ),  # 4 diffs in first 4 positions: A↔T, T↔A, C↔G, G↔C
            ],
        )
        # Per-sample mismatch overrides — sample-level is authoritative in this codebase.
        for s in run.samples:
            s.barcode_mismatches_index1 = 2

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].index_type == "i7"
        assert collisions[0].hamming_distance == 4
        assert collisions[0].mismatch_threshold == 4  # 2 * m_i7 = 4

    def test_combined_threshold_scales_with_configured_mismatches(self):
        """With per-sample m_i7=2 and m_i5=1, combined threshold becomes 2*(2+1) = 6."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "TTCGATCG", "GCTAGCTT", lanes=[1]
                ),  # d_i7=1, d_i5=1, combined=2 — far below 6
            ],
        )
        # Per-sample mismatch overrides (run-level alone doesn't propagate when
        # per-sample value is set, which it is by default).
        for s in run.samples:
            s.barcode_mismatches_index1 = 2
            s.barcode_mismatches_index2 = 1

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].mismatch_threshold == 6  # 2 * (2 + 1)

    def test_per_sample_mismatch_override_respected(self):
        """A sample's per-sample barcode_mismatches_index1 raises the pair threshold."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            barcode_mismatches_index1=1,
            barcode_mismatches_index2=1,
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "", lanes=[1]),
                self._make_sample_with_indexes(
                    "S2", "TTCGATCG", "", lanes=[1]
                ),  # d_i7=2 — under default would only just collide at 2 ≤ 2
            ],
        )
        # Bump S1's per-sample mismatch budget to 2 — pair-effective m becomes 2.
        run.samples[0].barcode_mismatches_index1 = 2

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 1
        assert collisions[0].mismatch_threshold == 4  # max(2,1)*2 = 4

    def test_samples_without_indexes_skipped(self):
        """Samples without indexes are skipped in collision detection."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            barcode_mismatches_index1=1,
            barcode_mismatches_index2=1,
            samples=[
                self._make_sample_with_indexes("S1", "ATCGATCG", "GCTAGCTA", lanes=[1]),
                Sample(sample_id="S2", lanes=[1]),  # No indexes
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 0


class TestDistanceMatrix:
    """Tests for per-lane distance matrix calculation."""

    def _make_sample_with_indexes(
        self, sample_id: str, i7_seq: str = "", i5_seq: str = "", lanes: list[int] = None
    ) -> Sample:
        """Helper to create a sample with indexes."""
        index_pair = None
        if i7_seq:
            index_pair = IndexPair(
                id=f"pair_{sample_id}",
                name=f"Pair {sample_id}",
                index1=Index(name=f"i7_{sample_id}", sequence=i7_seq, index_type=IndexType.I7),
                index2=Index(name=f"i5_{sample_id}", sequence=i5_seq, index_type=IndexType.I5)
                if i5_seq
                else None,
            )
        return Sample(sample_id=sample_id, index_pair=index_pair, lanes=lanes or [])

    def test_matrix_per_lane(self):
        """Matrices are created per lane."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTT", "GGGG", lanes=[1]),
                self._make_sample_with_indexes("S3", "AAAA", "CCCC", lanes=[2]),
                self._make_sample_with_indexes("S4", "TTTT", "GGGG", lanes=[2]),
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        assert 1 in matrices
        assert 2 in matrices
        assert len(matrices[1].sample_names) == 2
        assert len(matrices[2].sample_names) == 2

    def test_matrix_dimensions(self):
        """Matrix has correct dimensions for lane."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTT", "GGGG", lanes=[1]),
                self._make_sample_with_indexes("S3", "AAAA", "CCCC", lanes=[1]),
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        matrix = matrices[1]
        assert len(matrix.sample_names) == 3
        assert len(matrix.i7_distances) == 3
        assert len(matrix.i7_distances[0]) == 3
        assert len(matrix.i5_distances) == 3
        assert len(matrix.i5_distances[0]) == 3

    def test_matrix_symmetry(self):
        """Matrix is symmetric."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAAAAAA", "CCCCCCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTTTTTT", "GGGGGGGG", lanes=[1]),
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        matrix = matrices[1]
        assert matrix.i7_distances[0][1] == matrix.i7_distances[1][0]
        assert matrix.i5_distances[0][1] == matrix.i5_distances[1][0]

    def test_oversized_lane_heatmap_is_skipped(self, monkeypatch):
        """The O(n^2) distance matrix is for VISUALISATION; building it for a
        lane with thousands of samples would exhaust memory. Lanes beyond the
        heatmap cap are skipped (collision DETECTION still runs separately).
        """
        from seqsetup.services import index_collision_validator as icv

        monkeypatch.setattr(icv, "MAX_HEATMAP_SAMPLES", 3)
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTT", "GGGG", lanes=[1]),
                self._make_sample_with_indexes("S3", "ACAC", "GTGT", lanes=[1]),
                self._make_sample_with_indexes("S4", "GTGT", "ACAC", lanes=[1]),
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        assert 1 not in matrices  # 4 > cap 3 → no heatmap matrix built

    def test_lane_at_heatmap_cap_still_built(self, monkeypatch):
        from seqsetup.services import index_collision_validator as icv

        monkeypatch.setattr(icv, "MAX_HEATMAP_SAMPLES", 3)
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTT", "GGGG", lanes=[1]),
                self._make_sample_with_indexes("S3", "ACAC", "GTGT", lanes=[1]),
            ],
        )
        matrices = IndexCollisionValidator.calculate_index_distances(run)
        assert 1 in matrices
        assert len(matrices[1].sample_names) == 3

    def test_matrix_diagonal_is_none(self):
        """Diagonal entries are None (no self-comparison)."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAAAAAA", "CCCCCCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTTTTTT", "GGGGGGGG", lanes=[1]),
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        matrix = matrices[1]
        assert matrix.i7_distances[0][0] is None
        assert matrix.i7_distances[1][1] is None
        assert matrix.i5_distances[0][0] is None
        assert matrix.i5_distances[1][1] is None

    def test_matrix_correct_distances(self):
        """Matrix contains correct distance values."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "AATT", "CCGG", lanes=[1]),  # 2 diff each
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        matrix = matrices[1]
        assert matrix.i7_distances[0][1] == 2
        assert matrix.i5_distances[0][1] == 2
        assert matrix.combined_distances[0][1] == 4  # 2 + 2

    def test_combined_distance_calculation(self):
        """Combined distance is sum of i7 and i5 distances."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "AAAT", "CCCG", lanes=[1]),  # 1 diff each
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        matrix = matrices[1]
        assert matrix.i7_distances[0][1] == 1
        assert matrix.i5_distances[0][1] == 1
        assert matrix.combined_distances[0][1] == 2  # 1 + 1

    def test_combined_distance_only_i7(self):
        """Combined distance equals i7 when no i5 indexes."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "", lanes=[1]),  # No i5
                self._make_sample_with_indexes("S2", "AATT", "", lanes=[1]),  # No i5
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        matrix = matrices[1]
        assert matrix.i7_distances[0][1] == 2
        assert matrix.i5_distances[0][1] is None
        assert matrix.combined_distances[0][1] == 2  # Just i7

    def test_combined_distance_diagonal_is_none(self):
        """Combined distance diagonal entries are None."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTT", "GGGG", lanes=[1]),
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        matrix = matrices[1]
        assert matrix.combined_distances[0][0] is None
        assert matrix.combined_distances[1][1] is None

    def test_matrix_empty_lanes_all_lanes(self):
        """Samples with empty lanes appear in all lanes."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",  # 8 lanes
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[]),  # All lanes
                self._make_sample_with_indexes("S2", "TTTT", "GGGG", lanes=[]),  # All lanes
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        # Should have matrices for all 8 lanes
        assert len(matrices) == 8
        for lane in range(1, 9):
            assert lane in matrices
            assert len(matrices[lane].sample_names) == 2

    def test_matrix_uses_sample_id_for_names(self):
        """Matrix uses sample_id for display names."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("MySample1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("MySample2", "TTTT", "GGGG", lanes=[1]),
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        assert matrices[1].sample_names == ["MySample1", "MySample2"]

    def test_single_sample_lane_no_matrix(self):
        """Lanes with single sample don't get a matrix."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "TTTT", "GGGG", lanes=[2]),
            ],
        )

        matrices = IndexCollisionValidator.calculate_index_distances(run)
        # Neither lane has 2+ samples
        assert len(matrices) == 0


class TestValidateRun:
    """Tests for the main validate_run method."""

    def test_returns_validation_result(self):
        """validate_run returns a ValidationResult."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[Sample(sample_id="S1")],
        )

        result = ValidationService.validate_run(run)
        assert hasattr(result, "duplicate_sample_ids")
        assert hasattr(result, "index_collision_groups")
        assert hasattr(result, "distance_matrices")

    def test_has_errors_property(self):
        """has_errors property works correctly."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                Sample(sample_id="S1"),
                Sample(sample_id="S1"),  # Duplicate
            ],
        )

        result = ValidationService.validate_run(run)
        assert result.has_errors is True

    def test_no_errors_when_valid(self):
        """has_errors is False when run is valid.

        run_cycles was missing here, which the checks now refuse: a run with
        no cycle counts has an empty [Reads] section in its sheet (outside
        review of f490536, F2). A valid run has counts, so this one does.
        """
        run = SequencingRun(
            run_name="Valid run",
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 8, 8),
            samples=[
                Sample(
                    sample_id="S1",
                    index_pair=IndexPair(
                        id="pair_S1",
                        name="pair1",
                        index1=Index(name="i7_S1", sequence="ATCGATCG", index_type=IndexType.I7),
                        index2=Index(name="i5_S1", sequence="GCTAGCTA", index_type=IndexType.I5),
                    ),
                ),
                Sample(
                    sample_id="S2",
                    index_pair=IndexPair(
                        id="pair_S2",
                        name="pair2",
                        index1=Index(name="i7_S2", sequence="TTAGCCGA", index_type=IndexType.I7),
                        index2=Index(name="i5_S2", sequence="CGATTCGA", index_type=IndexType.I5),
                    ),
                ),
            ],
        )

        result = ValidationService.validate_run(run)
        assert result.has_errors is False

    def test_empty_samples_returns_empty_matrices(self):
        """Empty samples list returns empty distance matrices dict."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[],
        )

        result = ValidationService.validate_run(run)
        assert result.distance_matrices == {}

    def test_validate_run_includes_color_balance(self):
        """validate_run includes color balance in result."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[Sample(sample_id="S1")],
        )

        result = ValidationService.validate_run(run)
        assert hasattr(result, "color_balance")


class _StubTestProfileRepo:
    """Minimal stub: every test_id lookup returns None.

    Triggers the same exporter gating condition (both repos present)
    without exercising real profile resolution.
    """

    def list_by_test_name(self, test_id):
        return []


class _StubAppProfileRepo:
    """Minimal stub: every app profile lookup returns None."""

    def get_by_name_version(self, name, version):
        return None


class TestOverrideCyclesMatchRunCycles:
    """A sample's effective OverrideCycles must reconcile segment-for-segment
    with the run's declared [Reads] — BCL Convert rejects/miscalls a sheet whose
    OverrideCycles don't sum to the declared cycle counts. Blocks approval."""

    def _idx(self):
        return Index(name="i7", sequence="ATTACTCG", index_type=IndexType.I7)

    def test_explicit_override_read_segment_mismatch_is_error(self):
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[Sample(sample_id="S1", index1=self._idx(),
                            override_cycles="Y100;I10;I10;Y151")],  # read1 100 != 151
        )
        result = ValidationService.validate_run(run)
        errs = [e for e in result.configuration_errors
                if e.category == "override_cycles_mismatch"]
        assert len(errs) == 1
        assert "S1" in errs[0].sample_names
        assert errs[0].severity.value == "error"

    def test_matching_override_no_error(self):
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[Sample(sample_id="S1", index1=self._idx(),
                            override_cycles="Y151;I8N2;I8N2;Y151")],  # read1 151 == 151
        )
        result = ValidationService.validate_run(run)
        assert not [e for e in result.configuration_errors
                    if e.category == "override_cycles_mismatch"]

    def test_calculated_override_never_false_positives(self):
        # No explicit override -> calculated on the fly; it matches by construction.
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[Sample(sample_id="S1", index1=self._idx())],
        )
        result = ValidationService.validate_run(run)
        assert not [e for e in result.configuration_errors
                    if e.category == "override_cycles_mismatch"]

    def test_single_end_three_segment_override_not_blocked(self):
        # Single-end run (read2=0): the canonical 3-segment override must not be
        # wrongly flagged (it has no Read2 segment).
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 0, 10, 10),  # read2=0 → single-end
            samples=[Sample(sample_id="S1", index1=self._idx(),
                            override_cycles="Y151;I10;I10")],
        )
        result = ValidationService.validate_run(run)
        assert not [e for e in result.configuration_errors
                    if e.category == "override_cycles_mismatch"]

    def test_single_end_override_with_zero_read2_segment_is_error(self):
        # BCL Convert needs one OverrideCycles segment per read in RunInfo.xml.
        # A "...;Y0" (stored by the auto-calc path before it stopped emitting
        # it) has four segments for a three-read run and is rejected.
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 0, 10, 10),
            samples=[Sample(sample_id="S1", index1=self._idx(),
                            override_cycles="Y151;I10;I10;Y0")],
        )
        result = ValidationService.validate_run(run)
        errs = [e for e in result.configuration_errors
                if e.category == "override_cycles_mismatch"]
        assert len(errs) == 1
        assert errs[0].sample_names == ["S1"]
        # The operator is told the way out: clearing recalculates the value.
        assert "clear" in errs[0].message.lower()

    def test_malformed_override_is_error_even_when_sums_match(self):
        # '151' has no letter and 'Y151N' a dangling letter; the digit sums
        # still match the run, so only a format check catches it.
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[Sample(sample_id="S1", index1=self._idx(),
                            override_cycles="151;I10;I10;Y151N")],
        )
        result = ValidationService.validate_run(run)
        errs = [e for e in result.configuration_errors
                if e.category == "override_cycles_invalid"]
        assert len(errs) == 1
        assert errs[0].sample_names == ["S1"]
        assert errs[0].severity.value == "error"

    def test_malformed_read_override_pattern_is_error(self):
        # 'U8YY*' is in the pattern alphabet, but the stray 'Y' was silently
        # dropped when the pattern was applied ('U8Y143').
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[Sample(sample_id="S1", index1=self._idx(),
                            read1_override_pattern="U8YY*")],
        )
        result = ValidationService.validate_run(run)
        errs = [e for e in result.configuration_errors
                if e.category == "override_cycles_invalid"]
        assert len(errs) == 1
        assert errs[0].sample_names == ["S1"]

    def test_unused_malformed_pattern_not_flagged(self):
        # A pattern only shapes the sheet for an indexed sample and a read the
        # run performs; an unused one must not block Ready (the operator has
        # no way to edit it).
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 0, 10, 10),  # single-end: no Read2
            samples=[
                Sample(sample_id="S1", read1_override_pattern="YY*"),  # no index
                Sample(sample_id="S2", index1=self._idx(),
                       read2_override_pattern="Y*N"),  # read2 not performed
            ],
        )
        result = ValidationService.validate_run(run)
        assert not [e for e in result.configuration_errors
                    if e.category == "override_cycles_invalid"]

    def test_invalid_message_says_how_to_fix(self):
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[Sample(sample_id="S1", index1=self._idx(),
                            read1_override_pattern="U8YY*")],
        )
        result = ValidationService.validate_run(run)
        err = next(e for e in result.configuration_errors
                   if e.category == "override_cycles_invalid")
        assert "index kit" in err.message

    def test_valid_override_and_pattern_not_flagged_invalid(self):
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[
                Sample(sample_id="S1", index1=self._idx(),
                       override_cycles="U8Y143;I8N2;N10;Y151"),
                Sample(sample_id="S2", index1=self._idx(),
                       read1_override_pattern="N2Y*N3"),
            ],
        )
        result = ValidationService.validate_run(run)
        assert not [e for e in result.configuration_errors
                    if e.category == "override_cycles_invalid"]

    def test_genuine_mismatch_still_flagged_after_zero_filter(self):
        # The zero-filter must not mask a real read1 mismatch.
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[Sample(sample_id="S1", index1=self._idx(),
                            override_cycles="Y100;I10;I10;Y151")],
        )
        result = ValidationService.validate_run(run)
        assert any(e.category == "override_cycles_mismatch"
                   for e in result.configuration_errors)

    def test_residual_wildcard_is_error_not_skipped(self):
        # A '*' must never reach the Sample Sheet — it is not valid BCL Convert
        # OverrideCycles. The model now rejects '*' on assignment, so simulate a
        # value that slipped past (legacy data / direct bypass) and confirm the
        # reconciliation check BLOCKS approval rather than silently skipping it.
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        sample = Sample(sample_id="S1", index1=self._idx(),
                        override_cycles="Y151;I10;I10;Y151")
        object.__setattr__(sample, "override_cycles", "Y*;I10;I10;Y*")
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
            samples=[sample],
        )
        result = ValidationService.validate_run(run)
        errs = [e for e in result.configuration_errors
                if e.category == "override_cycles_mismatch"]
        assert len(errs) == 1
        assert "S1" in errs[0].sample_names
        assert errs[0].severity.value == "error"


class TestMissingTestIdRequiresApproval:
    """When profile repos are configured, samples without test_id must block approval.

    Without this check, the SampleSheet v2 exporter silently emits no BCLConvert
    sections for samples lacking test_id (and emits no BCLConvert section at all
    when no sample has one), producing an unusable Sample Sheet.
    """

    def test_missing_test_id_with_repos_emits_error(self):
        """A sample with blank test_id produces a missing_test_id error when both repos present."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[Sample(sample_id="S1", test_id="")],
        )

        result = ValidationService.validate_run(
            run,
            test_profile_repo=_StubTestProfileRepo(),
            app_profile_repo=_StubAppProfileRepo(),
        )
        missing_test_id = [
            e for e in result.configuration_errors if e.category == "missing_test_id"
        ]
        assert len(missing_test_id) == 1
        assert "S1" in missing_test_id[0].sample_names
        assert missing_test_id[0].severity.value == "error"

    def test_missing_test_id_without_repos_emits_no_error(self):
        """No missing_test_id error when profile repos are absent (hardcoded export path)."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[Sample(sample_id="S1", test_id="")],
        )

        result = ValidationService.validate_run(run)  # no repos
        missing_test_id = [
            e for e in result.configuration_errors if e.category == "missing_test_id"
        ]
        assert missing_test_id == []

    def test_repos_less_call_does_not_poison_later_repos_bearing_call(self):
        """The edit page validates with NO repos (skipping the test_id / profile
        checks); the Mark-Ready gate validates the SAME run (same id+updated_at)
        WITH repos. The gate must not be served a cached repos-less result — that
        would promote a run with a missing test_id, silently dropping a patient's
        reads. Regression for the validation-cache-key bypass."""
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[Sample(sample_id="S1", test_id="")],
        )
        # Edit-page path: no repos -> test_id check skipped, result cached.
        edit = ValidationService.validate_run(run)
        assert not any(e.category == "missing_test_id"
                       for e in edit.configuration_errors)
        # Mark-Ready path: SAME run, WITH repos -> must detect the missing test_id.
        gate = ValidationService.validate_run(
            run,
            test_profile_repo=_StubTestProfileRepo(),
            app_profile_repo=_StubAppProfileRepo(),
        )
        assert any(e.category == "missing_test_id"
                   for e in gate.configuration_errors), \
            "repos-less cached result poisoned the repos-bearing Mark-Ready gate"

    def test_all_samples_with_test_id_emits_no_error(self):
        """No missing_test_id error when every sample has a test_id."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                Sample(sample_id="S1", test_id="TEST-1"),
                Sample(sample_id="S2", test_id="TEST-2"),
            ],
        )

        result = ValidationService.validate_run(
            run,
            test_profile_repo=_StubTestProfileRepo(),
            app_profile_repo=_StubAppProfileRepo(),
        )
        missing_test_id = [
            e for e in result.configuration_errors if e.category == "missing_test_id"
        ]
        assert missing_test_id == []

    def test_partial_missing_test_id_aggregates(self):
        """All samples without test_id are listed; samples with test_id are not."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                Sample(sample_id="S1", test_id="TEST-1"),
                Sample(sample_id="S2", test_id=""),
                Sample(sample_id="S3", test_id=""),
            ],
        )

        result = ValidationService.validate_run(
            run,
            test_profile_repo=_StubTestProfileRepo(),
            app_profile_repo=_StubAppProfileRepo(),
        )
        missing_test_id = [
            e for e in result.configuration_errors if e.category == "missing_test_id"
        ]
        # One aggregated error listing both affected samples
        assert len(missing_test_id) == 1
        assert sorted(missing_test_id[0].sample_names) == ["S2", "S3"]


class TestColorBalance:
    """Tests for color balance calculation."""

    def _make_sample_with_indexes(
        self, sample_id: str, i7_seq: str = "", i5_seq: str = "", lanes: list[int] = None
    ) -> Sample:
        """Helper to create a sample with indexes."""
        index_pair = None
        if i7_seq:
            index_pair = IndexPair(
                id=f"pair_{sample_id}",
                name=f"Pair {sample_id}",
                index1=Index(name=f"i7_{sample_id}", sequence=i7_seq, index_type=IndexType.I7),
                index2=Index(name=f"i5_{sample_id}", sequence=i5_seq, index_type=IndexType.I5)
                if i5_seq
                else None,
            )
        return Sample(sample_id=sample_id, index_pair=index_pair, lanes=lanes or [])

    def test_color_balance_per_lane(self):
        """Color balance is calculated per lane."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCG", "GCTA", lanes=[1]),
                self._make_sample_with_indexes("S2", "ATCG", "GCTA", lanes=[2]),
            ],
        )

        color_balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        assert 1 in color_balance
        assert 2 in color_balance

    def test_color_balance_base_counts(self):
        """Color balance correctly counts bases at each position."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "", lanes=[1]),
                self._make_sample_with_indexes("S2", "CCCC", "", lanes=[1]),
                self._make_sample_with_indexes("S3", "GGGG", "", lanes=[1]),
                self._make_sample_with_indexes("S4", "TTTT", "", lanes=[1]),
            ],
        )

        color_balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        lane_balance = color_balance[1]
        i7_balance = lane_balance.i7_balance

        # Each position should have 1 of each base
        for pos in i7_balance.positions:
            assert pos.a_count == 1
            assert pos.c_count == 1
            assert pos.g_count == 1
            assert pos.t_count == 1

    def test_color_balance_channel1(self):
        """Channel 1 (Blue) includes A and C bases (XLEAP default)."""
        from seqsetup.models.validation import PositionColorBalance

        pos = PositionColorBalance(position=1, a_count=2, c_count=2, g_count=0, t_count=0)
        assert pos.channel1_count == 4  # A + C (Blue channel)
        assert pos.channel1_percent == 100.0

    def test_color_balance_channel2(self):
        """Channel 2 (Green) includes C and T bases (XLEAP default)."""
        from seqsetup.models.validation import PositionColorBalance

        pos = PositionColorBalance(position=1, a_count=0, c_count=2, g_count=0, t_count=2)
        assert pos.channel2_count == 4  # C + T (Green channel)
        assert pos.channel2_percent == 100.0

    def test_color_balance_status_ok(self):
        """Status is OK when both channels have good coverage."""
        from seqsetup.models.validation import ColorBalanceStatus, PositionColorBalance

        pos = PositionColorBalance(position=1, a_count=1, c_count=1, g_count=1, t_count=1)
        assert pos.status == ColorBalanceStatus.OK

    def test_color_balance_status_error_all_g(self):
        """Status is ERROR when all bases are G (no signal)."""
        from seqsetup.models.validation import ColorBalanceStatus, PositionColorBalance

        pos = PositionColorBalance(position=1, a_count=0, c_count=0, g_count=4, t_count=0)
        assert pos.status == ColorBalanceStatus.ERROR

    def test_color_balance_status_error_no_channel2(self):
        """Status is ERROR when no channel 2 signal (XLEAP: no C or T)."""
        from seqsetup.models.validation import ColorBalanceStatus, PositionColorBalance

        # Only A and G = channel2 (C+T) has 0 signal
        pos = PositionColorBalance(position=1, a_count=2, c_count=0, g_count=2, t_count=0)
        assert pos.status == ColorBalanceStatus.ERROR

    def test_color_balance_status_error_no_red(self):
        """Status is ERROR when no red signal (all A+G)."""
        from seqsetup.models.validation import ColorBalanceStatus, PositionColorBalance

        pos = PositionColorBalance(position=1, a_count=2, c_count=0, g_count=2, t_count=0)
        assert pos.status == ColorBalanceStatus.ERROR

    def test_color_balance_status_warning_low_channel1(self):
        """Status is WARNING when channel 1 is below 25%."""
        from seqsetup.models.validation import ColorBalanceStatus, PositionColorBalance

        # XLEAP: channel1 (Blue) = A+C. Only 1 A out of 10 = 10% channel1
        pos = PositionColorBalance(position=1, a_count=1, c_count=0, g_count=4, t_count=5)
        assert pos.channel1_percent < 25
        assert pos.status == ColorBalanceStatus.WARNING

    def test_color_balance_status_warning_low_channel2(self):
        """Status is WARNING when channel 2 is below 25%."""
        from seqsetup.models.validation import ColorBalanceStatus, PositionColorBalance

        # XLEAP: channel2 (Green) = C+T. Only 1 T out of 10 = 10% channel2
        pos = PositionColorBalance(position=1, a_count=5, c_count=0, g_count=4, t_count=1)
        assert pos.channel2_percent < 25
        assert pos.status == ColorBalanceStatus.WARNING

    def test_color_balance_empty_lanes_all_lanes(self):
        """Samples with empty lanes appear in all lanes."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",  # 8 lanes
            samples=[
                self._make_sample_with_indexes("S1", "ATCG", "GCTA", lanes=[]),
            ],
        )

        color_balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        # Should have balance for all 8 lanes
        assert len(color_balance) == 8

    def test_color_balance_sample_count(self):
        """Lane color balance tracks sample count."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCG", "", lanes=[1]),
                self._make_sample_with_indexes("S2", "GCTA", "", lanes=[1]),
                self._make_sample_with_indexes("S3", "TTTT", "", lanes=[1]),
            ],
        )

        color_balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        assert color_balance[1].sample_count == 3

    def test_color_balance_has_issues(self):
        """Lane has_issues detects problems."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "GGGG", "", lanes=[1]),  # All G = no signal
                self._make_sample_with_indexes("S2", "GGGG", "", lanes=[1]),
            ],
        )

        color_balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        assert color_balance[1].has_issues is True

    def test_color_balance_no_issues_balanced(self):
        """Lane has_issues is False when balanced."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCG", "", lanes=[1]),
                self._make_sample_with_indexes("S2", "GCTA", "", lanes=[1]),
                self._make_sample_with_indexes("S3", "CGAT", "", lanes=[1]),
                self._make_sample_with_indexes("S4", "TAGC", "", lanes=[1]),
            ],
        )

        color_balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        assert color_balance[1].has_issues is False

    def test_reverse_complement_helper(self):
        """reverse_complement produces correct output."""
        assert reverse_complement("ATCG") == "CGAT"
        assert reverse_complement("AAAA") == "TTTT"
        assert reverse_complement("GCTA") == "TAGC"
        assert reverse_complement("") == ""

    def test_color_balance_i5_forward_orientation(self):
        """i5 sequences are used as-is for forward orientation."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCG", "AAAA", lanes=[1]),
                self._make_sample_with_indexes("S2", "GCTA", "AAAA", lanes=[1]),
            ],
        )

        # Forward orientation: i5 sequences are AAAA (all A)
        color_balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        i5_balance = color_balance[1].i5_balance
        assert i5_balance is not None
        # All A at every position
        for pos in i5_balance.positions:
            assert pos.a_count == 2
            assert pos.t_count == 0

    def test_color_balance_i5_reverse_complement_orientation(self):
        """i5 sequences are reverse-complemented for RC orientation."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "ATCG", "AAAA", lanes=[1]),
                self._make_sample_with_indexes("S2", "GCTA", "AAAA", lanes=[1]),
            ],
        )

        # Reverse-complement: AAAA -> TTTT, so all T at every position
        color_balance = ColorAnalysisValidator.calculate_color_balance(
            run, i5_orientation="reverse-complement"
        )
        i5_balance = color_balance[1].i5_balance
        assert i5_balance is not None
        for pos in i5_balance.positions:
            assert pos.a_count == 0
            assert pos.t_count == 2

    def test_color_balance_i5_rc_does_not_affect_i7(self):
        """i7 sequences are never reverse-complemented regardless of i5 orientation."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[
                self._make_sample_with_indexes("S1", "AAAA", "CCCC", lanes=[1]),
                self._make_sample_with_indexes("S2", "AAAA", "CCCC", lanes=[1]),
            ],
        )

        color_balance = ColorAnalysisValidator.calculate_color_balance(
            run, i5_orientation="reverse-complement"
        )
        i7_balance = color_balance[1].i7_balance
        assert i7_balance is not None
        # i7 should still be AAAA (not reverse-complemented)
        for pos in i7_balance.positions:
            assert pos.a_count == 2
            assert pos.t_count == 0

class TestValidationServiceEdgeCases:
    """Edge case tests for ValidationService."""

    def test_validate_empty_run(self):
        """Empty run (no samples) should validate without errors."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[],
        )

        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 0

    def test_validate_single_sample_run(self):
        """Single sample run should validate without collisions."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[Sample(sample_id="ONLY_ONE")],
        )

        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 0

    def test_validate_very_large_run(self):
        """Large run with many samples should be validated."""
        samples = [
            Sample(sample_id=f"SAMPLE_{i:05d}") for i in range(100)
        ]
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=samples,
        )

        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 0  # All unique IDs

    def test_validate_all_samples_same_id(self):
        """All samples with same ID should trigger duplicate error."""
        samples = [
            Sample(sample_id="DUPLICATE") for _ in range(5)
        ]
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=samples,
        )

        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 1
        assert "5 times" in errors[0]

    def test_hamming_distance_empty_strings(self):
        """Hamming distance for empty strings."""
        dist = hamming_distance("", "")
        assert dist == 0

    def test_hamming_distance_empty_vs_nonempty(self):
        """Hamming distance with one empty string."""
        dist = hamming_distance("", "ATCG")
        assert dist == 0  # 0-length overlap

    def test_hamming_distance_very_long_sequences(self):
        """Hamming distance for very long sequences."""
        seq1 = "ATCG" * 1000  # 4000 bp
        seq2 = "ATCG" * 1000
        dist = hamming_distance(seq1, seq2)
        assert dist == 0

    def test_hamming_distance_long_sequences_one_diff(self):
        """Hamming distance for long sequences with one difference."""
        seq1 = "A" + "ATCG" * 999 + "TC"
        seq2 = "T" + "ATCG" * 999 + "TC"
        dist = hamming_distance(seq1, seq2)
        assert dist == 1

    def test_reverse_complement_all_bases(self):
        """Reverse complement of all bases."""
        from seqsetup.services.validation_utils import reverse_complement
        assert reverse_complement("A") == "T"
        assert reverse_complement("T") == "A"
        assert reverse_complement("C") == "G"
        assert reverse_complement("G") == "C"

    def test_reverse_complement_with_n(self):
        """Reverse complement with N (ambiguous base)."""
        from seqsetup.services.validation_utils import reverse_complement
        assert reverse_complement("ATCN") == "NGAT"

    def test_reverse_complement_empty(self):
        """Reverse complement of empty string."""
        from seqsetup.services.validation_utils import reverse_complement
        assert reverse_complement("") == ""

    def test_reverse_complement_long_sequence(self):
        """Reverse complement of long sequence."""
        from seqsetup.services.validation_utils import reverse_complement
        original = "ATCGATCGATCG"
        rc = reverse_complement(original)
        # RC of ATCGATCGATCG = CGATCGATCGAT
        assert rc == "CGATCGATCGAT"

    def test_color_balance_empty_run(self):
        """Color balance for empty run returns empty dict."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[],
        )

        balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        assert balance == {}

    def test_color_balance_single_sample(self):
        """Color balance for single sample."""
        sample = Sample(
            sample_id="S1",
            index1=Index(name="i7", sequence="ATCGATCG", index_type=IndexType.I7),
        )
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[sample],
        )

        balance = ColorAnalysisValidator.calculate_color_balance(run, i5_orientation="forward")
        # Should have calculation for this run
        assert len(balance) > 0

    def test_dark_cycles_empty_run(self):
        """Dark cycle detection for empty run returns empty list."""
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=[],
        )

        dark_cycles = ColorAnalysisValidator.validate_dark_cycles(run, i5_orientation="forward")
        assert dark_cycles == []

    def test_index_collision_lane_isolation(self):
        """Test that lane information is correctly used in collision detection."""
        from seqsetup.models.index import IndexPair
        
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            barcode_mismatches_index1=1,
            samples=[
                Sample(
                    sample_id="S1",
                    lanes=[1],
                    index_pair=IndexPair(
                        id="p1",
                        name="Pair1",
                        index1=Index(name="i7_1", sequence="ATCGATCG", index_type=IndexType.I7),
                        index2=Index(name="i5_1", sequence="GCTAGCTA", index_type=IndexType.I5),
                    ),
                ),
            ],
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        # Single sample should have no collisions
        assert len(collisions) == 0

    def test_index_collision_many_samples_unique_indexes(self):
        """Many samples on same lane with well-separated indexes have no collisions."""
        from seqsetup.models.index import IndexPair

        # All pairs have combined hamming distance >= 4 (well above threshold of 3)
        base_sequences = [
            ("AAAAAAAA", "CCCCCCCC"),
            ("TTTTTTTT", "GGGGGGGG"),
            ("AATTAATT", "CCGGCCGG"),
            ("TTAATTAA", "GGCCGGCC"),
            ("AAAATTTT", "CCCCGGGG"),
            ("TTTTAAAA", "GGGGCCCC"),
            ("AATTTTAA", "CCGGGGCC"),
            ("TTAAAATT", "GGCCCCGG"),
            ("ATATATAT", "CGCGCGCG"),
        ]

        samples = [
            Sample(
                sample_id=f"S{i}",
                lanes=[1],
                index_pair=IndexPair(
                    id=f"p{i}",
                    name=f"Pair{i}",
                    index1=Index(
                        name=f"i7_{i}",
                        sequence=base_sequences[i][0],
                        index_type=IndexType.I7,
                    ),
                    index2=Index(
                        name=f"i5_{i}",
                        sequence=base_sequences[i][1],
                        index_type=IndexType.I5,
                    ),
                ),
            )
            for i in range(len(base_sequences))
        ]
        run = SequencingRun(
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            samples=samples,
        )

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 0

    def test_validate_run_comprehensive(self):
        """Comprehensive validation of complete run."""
        from seqsetup.models.index import IndexPair
        
        run = SequencingRun(
            run_name="TestRun",
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            reagent_cycles=200,
            samples=[
                Sample(
                    sample_id="S1",
                    sample_name="Control",
                    index_pair=IndexPair(
                        id="p1",
                        name="Pair1",
                        index1=Index(name="i7_1", sequence="ATCGATCG", index_type=IndexType.I7),
                        index2=Index(name="i5_1", sequence="GCTAGCTA", index_type=IndexType.I5),
                    ),
                ),
                Sample(
                    sample_id="S2",
                    sample_name="Test",
                    index_pair=IndexPair(
                        id="p2",
                        name="Pair2",
                        index1=Index(name="i7_2", sequence="TTTTTTTT", index_type=IndexType.I7),
                        index2=Index(name="i5_2", sequence="AAAAAAAA", index_type=IndexType.I5),
                    ),
                ),
            ],
        )

        # Run through validation
        errors = ValidationService.validate_sample_ids(run)
        assert len(errors) == 0


class TestValidationCache:
    """Tests for ValidationService.validate_run memoization."""

    def test_validate_run_is_memoized_for_same_updated_at(self, monkeypatch):
        """Two consecutive validate_run calls on the same run state hit the cache."""
        from seqsetup.services.validation import ValidationService, clear_validation_cache

        clear_validation_cache()

        run = SequencingRun(
            run_name="MemoSmoke",
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
        )

        call_count = {"n": 0}
        original_uncached = ValidationService._validate_run_uncached
        def _spy(cls, *args, **kwargs):
            call_count["n"] += 1
            return original_uncached.__func__(cls, *args, **kwargs)
        monkeypatch.setattr(ValidationService, "_validate_run_uncached", classmethod(_spy))

        ValidationService.validate_run(run)
        ValidationService.validate_run(run)
        ValidationService.validate_run(run)
        assert call_count["n"] == 1, "Cache should serve subsequent calls"

    def test_validate_run_cache_invalidates_on_updated_at_change(self, monkeypatch):
        """A mutation bumps updated_at; cache invalidates."""
        from datetime import datetime, timezone, timedelta
        from seqsetup.services.validation import ValidationService, clear_validation_cache

        clear_validation_cache()
        run = SequencingRun(
            run_name="MemoInvalidate",
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
        )

        call_count = {"n": 0}
        original_uncached = ValidationService._validate_run_uncached
        def _spy(cls, *args, **kwargs):
            call_count["n"] += 1
            return original_uncached.__func__(cls, *args, **kwargs)
        monkeypatch.setattr(ValidationService, "_validate_run_uncached", classmethod(_spy))

        ValidationService.validate_run(run)
        # Simulate a mutation by bumping updated_at
        run.updated_at = datetime.now(timezone.utc) + timedelta(seconds=1)
        ValidationService.validate_run(run)
        assert call_count["n"] == 2, "Different updated_at must re-validate"

        collisions = IndexCollisionValidator.validate_index_collisions(run)
        assert len(collisions) == 0


class TestRunCyclesVsIndexLengthUsesEffectiveLength:
    """The cycle validator must compare against the kit-effective index
    length, not the raw stored sequence length. A 10bp sequence whose
    kit sets ``default_index1_cycles=8`` demuxes at 8 cycles — the
    Sample Sheet exports ``I8N2`` against 8 run cycles, which is valid.
    Comparing the raw 10bp length would block legitimate clinical
    configurations from going Ready.
    """

    def _build_run(self, *, index_cycles: int, seq_len: int, eff_cycles: int):
        from seqsetup.models.index import Index, IndexPair, IndexType
        run = SequencingRun(
            run_name="EffLen",
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="1.5B",
            run_cycles=RunCycles(151, 151, index_cycles, index_cycles),
        )
        seq = "A" * seq_len
        pair = IndexPair(
            id="p1", name="p1",
            index1=Index(name="i7", sequence=seq, index_type=IndexType.I7),
            index2=Index(name="i5", sequence=seq, index_type=IndexType.I5),
        )
        s = Sample(
            sample_id="S1",
            lanes=[1],
            index_pair=pair,
            index1_cycles=eff_cycles,
            index2_cycles=eff_cycles,
        )
        run.add_sample(s)
        return run

    def test_long_seq_short_effective_no_error(self):
        """10bp sequence + index1_cycles=8 + run.index1_cycles=8 → no error."""
        from seqsetup.services.validation import ValidationService
        run = self._build_run(index_cycles=8, seq_len=10, eff_cycles=8)
        errors = ValidationService._validate_run_cycles_vs_index_length(run)
        assert errors == [], f"Effective length should suppress error; got {errors}"

    def test_effective_exceeds_run_cycles_errors(self):
        """Effective length 12 against run.index1_cycles=8 → error reports 12bp, not raw length."""
        from seqsetup.services.validation import ValidationService
        run = self._build_run(index_cycles=8, seq_len=10, eff_cycles=12)
        errors = ValidationService._validate_run_cycles_vs_index_length(run)
        assert len(errors) == 2  # i7 + i5
        # Error message must use the effective length, not the stored sequence length.
        assert any("12bp" in e.message for e in errors)
        assert not any("10bp" in e.message for e in errors)


class TestIndexLengthConsistencyUsesEffectiveLength:
    """Lane-consistency check compares effective lengths so two samples
    sharing a kit with `default_index1_cycles=8` are consistent even if
    their raw sequence lengths differ (e.g. one 8bp, one 10bp pad)."""

    def test_same_effective_length_is_consistent(self):
        from seqsetup.models.index import Index, IndexPair, IndexType
        from seqsetup.services.validation import ValidationService
        run = SequencingRun(
            run_name="Mixed",
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="1.5B",
            run_cycles=RunCycles(151, 151, 8, 8),
        )
        pair_a = IndexPair(
            id="pa", name="pa",
            index1=Index(name="i7a", sequence="A" * 8, index_type=IndexType.I7),
            index2=Index(name="i5a", sequence="C" * 8, index_type=IndexType.I5),
        )
        pair_b = IndexPair(
            id="pb", name="pb",
            index1=Index(name="i7b", sequence="A" * 10, index_type=IndexType.I7),
            index2=Index(name="i5b", sequence="C" * 10, index_type=IndexType.I5),
        )
        run.add_sample(Sample(
            sample_id="S1", lanes=[1], index_pair=pair_a,
            index1_cycles=8, index2_cycles=8,
        ))
        run.add_sample(Sample(
            sample_id="S2", lanes=[1], index_pair=pair_b,
            index1_cycles=8, index2_cycles=8,
        ))
        errors = ValidationService._validate_index_length_consistency(run, [1])
        assert errors == []

class TestRunNameRequired:
    """A run must have a name before it can be marked Ready: an unnamed run
    is hard to tell apart on the dashboard and in the sequencer's run list."""

    def _errors(self, run_name):
        from seqsetup.services.validation import clear_validation_cache
        clear_validation_cache()
        run = SequencingRun(
            run_name=run_name,
            instrument_platform=InstrumentPlatform.NOVASEQ_X,
            flowcell_type="10B",
            run_cycles=RunCycles(151, 151, 10, 10),
        )
        result = ValidationService.validate_run(run)
        return [e for e in result.configuration_errors
                if e.category == "prerequisite_run_name"]

    def test_unnamed_run_is_error(self):
        errs = self._errors("")
        assert len(errs) == 1
        assert errs[0].severity.value == "error"
        assert "name" in errs[0].message.lower()

    def test_whitespace_only_name_is_error(self):
        assert len(self._errors("   ")) == 1

    def test_named_run_has_no_name_error(self):
        assert self._errors("Run_2026_09_25") == []
