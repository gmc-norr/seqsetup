"""Index collision detection and distance calculation for sequencing runs."""

import logging
from collections import defaultdict
from typing import Optional

from ..data.instruments import get_lanes_for_flowcell
from ..models.sample import Sample
from ..models.sequencing_run import SequencingRun
from ..models.validation import IndexCollision, IndexCollisionGroup, IndexDistanceMatrix
from .validation_utils import (
    effective_index_sequence,
    group_samples_by_lane,
    hamming_distance,
)


logger = logging.getLogger(__name__)

# Upper bound on the per-lane all-vs-all distance MATRIX (heatmap
# visualisation). The matrix is three n x n structures plus an n x n grid of
# rendered cells; building it for a lane of thousands of samples would exhaust
# memory/CPU. Collision DETECTION (validate_index_collisions) is a separate,
# memory-light O(n^2) scan that always runs — skipping the heatmap above this
# size does not weaken safety, only the visual aid. A heatmap larger than this
# is unreadable anyway.
MAX_HEATMAP_SAMPLES = 200


class IndexCollisionValidator:
    """Validator for detecting index collisions and calculating distance matrices."""

    # Legacy class attributes kept for any external callers that read them.
    # The actual collision thresholds are derived per-pair from the configured
    # barcode_mismatches_index1/index2 (run-level or per-sample) — see
    # _effective_mismatches and _check_sample_pair_collision below.
    I7_ONLY_MIN_DISTANCE = 3
    COMBINED_MIN_DISTANCE = 4

    @classmethod
    def _effective_mismatches(
        cls,
        sample1: Sample,
        sample2: Sample,
        run: SequencingRun,
        index_num: int,
        mismatches: Optional[dict] = None,
    ) -> int:
        """Return the pair-effective mismatch budget for the given index.

        Uses the larger of the two samples' numbers — a collision possible
        for either sample is a collision for the pair. A sample's number is
        the one the sheet gives BCL Convert when ``mismatches`` (the sheet
        plan's, keyed by (sample id, index number)) has it (spec 2026-10-05
        group A3, §2); else its per-sample value, falling back to the
        run-level default when that is None.
        """
        if index_num == 1:
            m1 = sample1.barcode_mismatches_index1
            m2 = sample2.barcode_mismatches_index1
            default = run.barcode_mismatches_index1
        else:
            m1 = sample1.barcode_mismatches_index2
            m2 = sample2.barcode_mismatches_index2
            default = run.barcode_mismatches_index2
        m1 = m1 if m1 is not None else default
        m2 = m2 if m2 is not None else default
        if mismatches:
            m1 = mismatches.get((sample1.id, index_num), m1)
            m2 = mismatches.get((sample2.id, index_num), m2)
        return max(m1, m2)

    @classmethod
    def validate_index_collisions(
        cls,
        run: SequencingRun,
        instrument_config=None,
        mismatches: Optional[dict] = None,
    ) -> list[IndexCollision]:
        """
        Detect index collisions within each lane.

        Indexes collide when their Hamming distance is <= the mismatch threshold.

        Args:
            run: Sequencing run to validate
            instrument_config: Optional InstrumentConfig for DB overrides
            mismatches: Optional sheet-plan mismatch numbers (see
                _effective_mismatches)

        Returns:
            List of IndexCollision objects describing each collision

        This is the per-pair form. It is O(pairs) in its OUTPUT as well as
        its work, which one shared index turns into millions of objects, so
        nothing in the application calls it: the production path is
        ``validate_index_collision_groups`` below, which reports one finding
        per group. This form is kept because it is the plainest statement of
        the comparison and the collision-rule unit tests drive it
        (docs/design/2026-10-17-collision-report-grouped-design.md).
        """
        collisions = []

        # Determine total lanes from flowcell
        total_lanes = get_lanes_for_flowcell(
            run.instrument_platform, run.flowcell_type, instrument_config
        )
        all_lanes = list(range(1, total_lanes + 1))

        # Group samples by lane
        lane_samples: dict[int, list[Sample]] = defaultdict(list)

        for sample in run.samples:
            if not sample.has_index:
                continue  # Skip samples without indexes

            if sample.lanes:
                # Sample assigned to specific lanes
                for lane in sample.lanes:
                    lane_samples[lane].append(sample)
            else:
                # Empty lanes = all lanes
                for lane in all_lanes:
                    lane_samples[lane].append(sample)

        # Check collisions in each lane
        for lane, samples in lane_samples.items():
            lane_collisions = cls._check_lane_collisions(samples, lane, run, mismatches)
            collisions.extend(lane_collisions)

        return collisions

    @classmethod
    def _collision_key(
        cls,
        sample: Sample,
        run: SequencingRun,
        mismatches: Optional[dict] = None,
    ) -> tuple:
        """Everything ``_check_sample_pair_collision`` reads about a sample
        except its id and name, which it only puts in the report.

        Two samples with the same key are therefore interchangeable for the
        comparison: one call on a representative decides the verdict for
        every pair across two groups. The key is
        (effective i7, effective i5, the sample's own effective mismatch
        number for index 1, and for index 2 — None when it has no i5, which
        makes the index-2 number unreadable by the i7-only rule).

        ``_effective_mismatches`` takes the LARGER of two samples' numbers,
        so holding each sample's own number in the key is enough.
        """
        i7_seq = effective_index_sequence(sample, 1, run)
        i5_seq = effective_index_sequence(sample, 2, run)
        m_i7 = cls._effective_mismatches(sample, sample, run, 1, mismatches)
        m_i5 = cls._effective_mismatches(sample, sample, run, 2, mismatches) if i5_seq else None
        return (i7_seq, i5_seq, m_i7, m_i5)

    @classmethod
    def validate_index_collision_groups(
        cls,
        run: SequencingRun,
        instrument_config=None,
        mismatches: Optional[dict] = None,
    ) -> list[IndexCollisionGroup]:
        """Detect index collisions within each lane, reported by group.

        The comparison is unchanged — ``_check_sample_pair_collision`` still
        decides every collision. What changes is what is collected: one
        finding per set of samples sharing one read index, and one per pair
        of such sets that is within the run's mismatch tolerance, instead of
        one object per colliding pair (docs/design/
        2026-10-17-collision-report-grouped-design.md).

        Groups are never merged by chaining: collisions within a tolerance
        are not transitive, so each pair of groups is reported on its own.

        Args:
            run: Sequencing run to validate
            instrument_config: Optional InstrumentConfig for DB overrides
            mismatches: Optional sheet-plan mismatch numbers (see
                _effective_mismatches)

        Returns:
            List of IndexCollisionGroup findings, every colliding
            (sample, sample, lane) triple derivable from them.
        """
        lane_samples = group_samples_by_lane(run, instrument_config=instrument_config)

        findings: list[IndexCollisionGroup] = []
        for lane in sorted(lane_samples):
            # Samples without an index took no part in the per-pair scan.
            indexed = [s for s in lane_samples[lane] if s.has_index]
            findings.extend(cls._lane_collision_groups(indexed, lane, run, mismatches))
        return findings

    @classmethod
    def _lane_collision_groups(
        cls,
        samples: list[Sample],
        lane: int,
        run: SequencingRun,
        mismatches: Optional[dict] = None,
    ) -> list[IndexCollisionGroup]:
        """The findings for one lane. See validate_index_collision_groups."""
        # First-seen order, so the report is deterministic.
        groups: dict[tuple, list[Sample]] = {}
        for sample in samples:
            groups.setdefault(cls._collision_key(sample, run, mismatches), []).append(sample)

        # A sample whose effective i7 is empty collided with nothing in the
        # per-pair scan (it returned None for every such pair), so its group
        # takes no part here.
        taking_part = [(key, members) for key, members in groups.items() if key[0]]

        findings: list[IndexCollisionGroup] = []
        for key, members in taking_part:
            if len(members) < 2:
                continue
            # Identical sequences: distance 0 on both indexes, which is
            # within every tolerance, so every pair inside the group
            # collides. The representative pair supplies the numbers.
            collision = cls._check_sample_pair_collision(
                members[0], members[1], lane, run, mismatches)
            # Unreachable: both distances are 0 here and every mismatch
            # number is clamped to 0-2 (Sample/SequencingRun.__setattr__ and
            # the sheet plan's is_allowed_mismatch), so 0 <= 2*m always. If
            # it ever did fire, the key and the comparison would disagree and
            # nothing in the report could be trusted — stopping loudly beats
            # reporting a set of findings built on a broken assumption.
            if collision is None:  # pragma: no cover - identical indexes always collide
                raise AssertionError(
                    f"lane {lane}: {members[0].id} and {members[1].id} hold the same "
                    f"read index {key[0]!r}/{key[1]!r} and the same mismatch numbers "
                    f"but the comparison does not call them a collision")
            findings.append(cls._group_from(collision, members, []))

        # One call per pair of groups. A lane of all-different indexes has
        # one group per sample, so this is the same number of comparisons
        # the per-pair scan made; the locals keep it that fast.
        compare = cls._check_sample_pair_collision
        build = cls._group_from
        for i in range(len(taking_part)):
            first = taking_part[i][1]
            representative = first[0]
            for j in range(i + 1, len(taking_part)):
                second = taking_part[j][1]
                collision = compare(representative, second[0], lane, run, mismatches)
                if collision:
                    findings.append(build(collision, first, second))
        return findings

    @staticmethod
    def _group_from(
        collision: IndexCollision,
        first: list[Sample],
        second: list[Sample],
    ) -> IndexCollisionGroup:
        """One finding, from the representative pair's collision and the two
        groups it stands for."""
        def name(sample: Sample) -> str:
            return sample.sample_id or sample.sample_name or sample.id

        return IndexCollisionGroup(
            lane=collision.lane,
            index_type=collision.index_type,
            sequence1=collision.sequence1,
            sequence2=collision.sequence2,
            hamming_distance=collision.hamming_distance,
            mismatch_threshold=collision.mismatch_threshold,
            sample1_ids=[s.id for s in first],
            sample1_names=[name(s) for s in first],
            sample2_ids=[s.id for s in second],
            sample2_names=[name(s) for s in second],
            i7_distance=collision.i7_distance,
            i7_threshold=collision.i7_threshold,
            i5_distance=collision.i5_distance,
            i5_threshold=collision.i5_threshold,
        )

    @classmethod
    def calculate_index_distances(
        cls,
        run: SequencingRun,
        instrument_config=None,
    ) -> dict[int, IndexDistanceMatrix]:
        """
        Calculate all-vs-all index distances per lane for heatmap visualization.

        Args:
            run: Sequencing run
            instrument_config: Optional InstrumentConfig for DB overrides

        Returns:
            Dict mapping lane number to IndexDistanceMatrix for samples in that lane
        """
        lane_samples = cls._indexed_samples_by_lane(run, instrument_config)

        # Calculate matrix for each lane
        matrices: dict[int, IndexDistanceMatrix] = {}

        for lane in sorted(lane_samples.keys()):
            samples = lane_samples[lane]
            if len(samples) < 2:
                continue
            # Skip the heatmap for very large lanes — the matrix is O(n^2)
            # memory and unreadable at that size; collision detection still
            # runs via validate_index_collisions. The bare module global is
            # read at call time so the cap stays tunable/testable.
            if len(samples) > MAX_HEATMAP_SAMPLES:
                logger.warning(
                    "Skipping index-distance heatmap for lane %s: %d samples "
                    "exceeds MAX_HEATMAP_SAMPLES (%d). Collisions are still "
                    "validated; only the visual heatmap is omitted.",
                    lane, len(samples), MAX_HEATMAP_SAMPLES,
                )
                continue
            matrices[lane] = cls._calculate_lane_distances(samples)

        return matrices

    @classmethod
    def lanes_too_large_to_draw(cls, run: SequencingRun, instrument_config=None) -> dict[int, int]:
        """Each lane whose heatmap calculate_index_distances leaves out for its
        size, with its number of indexed samples, so a page can say why it
        has none (outside review 2026-11-06, finding 6). The collision
        checks run on these lanes as on every other."""
        lane_samples = cls._indexed_samples_by_lane(run, instrument_config)
        return {lane: len(samples) for lane, samples in sorted(lane_samples.items())
                if len(samples) > MAX_HEATMAP_SAMPLES}

    @classmethod
    def _indexed_samples_by_lane(cls, run: SequencingRun,
                                 instrument_config=None) -> dict[int, list[Sample]]:
        """The run's indexed samples in each lane; a sample with no lanes is in
        every lane of its flowcell."""
        total_lanes = get_lanes_for_flowcell(
            run.instrument_platform, run.flowcell_type, instrument_config
        )
        all_lanes = list(range(1, total_lanes + 1))

        lane_samples: dict[int, list[Sample]] = defaultdict(list)

        for sample in run.samples:
            if not sample.has_index:
                continue  # Skip samples without indexes

            if sample.lanes:
                # Sample assigned to specific lanes
                for lane in sample.lanes:
                    lane_samples[lane].append(sample)
            else:
                # Empty lanes = all lanes
                for lane in all_lanes:
                    lane_samples[lane].append(sample)
        return lane_samples

    @classmethod
    def _check_lane_collisions(
        cls,
        samples: list[Sample],
        lane: int,
        run: SequencingRun,
        mismatches: Optional[dict] = None,
    ) -> list[IndexCollision]:
        """
        Check for index collisions among samples in a single lane.

        Thresholds are derived per-pair from configured barcode_mismatches_*
        (see _check_sample_pair_collision).

        Args:
            samples: Samples in this lane
            lane: Lane number
            run: Parent run (used to source mismatch tolerances)

        Returns:
            List of collisions found in this lane
        """
        collisions = []
        n = len(samples)

        for i in range(n):
            for j in range(i + 1, n):
                sample1 = samples[i]
                sample2 = samples[j]

                collision = cls._check_sample_pair_collision(
                    sample1, sample2, lane, run, mismatches)
                if collision:
                    collisions.append(collision)

        return collisions

    @classmethod
    def _check_sample_pair_collision(
        cls,
        sample1: Sample,
        sample2: Sample,
        lane: int,
        run: SequencingRun = None,
        mismatches: Optional[dict] = None,
    ) -> Optional[IndexCollision]:
        """
        Check if two samples have colliding indexes.

        Thresholds derive from configured barcode_mismatches_*:
        - i7-only: collision iff d_i7 <= 2 * m_i7
        - i7+i5: collision iff d_i7 <= 2 * m_i7 AND d_i5 <= 2 * m_i5 -- a read
          can fit both samples only when both indexes are that close. It is
          the default of DRAGEN's built-in BCL conversion, which the lab
          runs; standalone bcl-convert 3.10.5+ is stricter (either index).
          The user's decision, 2026-10-13 (docs/design/
          2026-10-12-collision-rule-design.md); it replaced the summed rule
          d_i7 + d_i5 <= 2 * (m_i7 + m_i5).

        Where m_i7 (m_i5) is the larger of the two samples' configured
        barcode_mismatches_index1 (index2), falling back to the run-level
        default. This matches the standard "two reads can collide within
        their mismatch budgets when their Hamming distance is no more than
        twice the budget" reasoning used in _validate_mismatch_threshold.

        Args:
            sample1: First sample
            sample2: Second sample
            lane: Lane number
            run: Parent run (required for threshold derivation; kept Optional
                for backward compatibility with any external callers — falls
                back to legacy hardcoded thresholds when None)

        Returns:
            IndexCollision if collision detected, None otherwise
        """
        # Compare the indexes over the cycles actually READ at demultiplexing,
        # not the full stored sequences. Two indexes identical over their read
        # cycles but differing in a masked tail (OverrideCycles I{n}N{mask})
        # demultiplex to the same barcode and MUST be flagged as colliding.
        i7_seq1 = effective_index_sequence(sample1, 1, run)
        i7_seq2 = effective_index_sequence(sample2, 1, run)
        i5_seq1 = effective_index_sequence(sample1, 2, run)
        i5_seq2 = effective_index_sequence(sample2, 2, run)

        # Skip if either sample lacks i7 index
        if not i7_seq1 or not i7_seq2:
            return None

        # Calculate i7 distance
        i7_distance = hamming_distance(i7_seq1, i7_seq2)

        # Check if both samples have i5 indexes
        both_have_i5 = bool(i5_seq1 and i5_seq2)

        if both_have_i5:
            i5_distance = hamming_distance(i5_seq1, i5_seq2)
            combined_distance = i7_distance + i5_distance
            if run is not None:
                m_i7 = cls._effective_mismatches(sample1, sample2, run, 1, mismatches)
                m_i5 = cls._effective_mismatches(sample1, sample2, run, 2, mismatches)
            else:
                m_i7 = m_i5 = 1  # legacy fallback: BCL Convert's default
            i7_threshold, i5_threshold = 2 * m_i7, 2 * m_i5

            if i7_distance <= i7_threshold and i5_distance <= i5_threshold:
                return IndexCollision(
                    sample1_id=sample1.id,
                    sample1_name=sample1.sample_id or sample1.sample_name or sample1.id,
                    sample2_id=sample2.id,
                    sample2_name=sample2.sample_id or sample2.sample_name or sample2.id,
                    lane=lane,
                    index_type="i7+i5",
                    sequence1=f"{i7_seq1}+{i5_seq1}",
                    sequence2=f"{i7_seq2}+{i5_seq2}",
                    hamming_distance=combined_distance,
                    mismatch_threshold=i7_threshold + i5_threshold,
                    i7_distance=i7_distance,
                    i7_threshold=i7_threshold,
                    i5_distance=i5_distance,
                    i5_threshold=i5_threshold,
                )
        else:
            if run is not None:
                m_i7 = cls._effective_mismatches(sample1, sample2, run, 1, mismatches)
                threshold = 2 * m_i7
            else:
                threshold = cls.I7_ONLY_MIN_DISTANCE - 1  # legacy fallback

            if i7_distance <= threshold:
                return IndexCollision(
                    sample1_id=sample1.id,
                    sample1_name=sample1.sample_id or sample1.sample_name or sample1.id,
                    sample2_id=sample2.id,
                    sample2_name=sample2.sample_id or sample2.sample_name or sample2.id,
                    lane=lane,
                    index_type="i7",
                    sequence1=i7_seq1,
                    sequence2=i7_seq2,
                    hamming_distance=i7_distance,
                    mismatch_threshold=threshold,
                    i7_distance=i7_distance,
                    i7_threshold=threshold,
                )

        return None

    @classmethod
    def _calculate_lane_distances(cls, samples: list[Sample]) -> IndexDistanceMatrix:
        """
        Calculate distance matrix for samples in a single lane.

        Args:
            samples: Samples in this lane

        Returns:
            IndexDistanceMatrix with distances between sample pairs
        """
        n = len(samples)

        sample_ids = [s.id for s in samples]
        sample_names = [s.sample_id or s.sample_name or s.id for s in samples]

        # Initialize matrices with None (diagonal will stay None)
        i7_distances: list[list[Optional[int]]] = [
            [None for _ in range(n)] for _ in range(n)
        ]
        i5_distances: list[list[Optional[int]]] = [
            [None for _ in range(n)] for _ in range(n)
        ]
        combined_distances: list[list[Optional[int]]] = [
            [None for _ in range(n)] for _ in range(n)
        ]

        for i in range(n):
            for j in range(i + 1, n):
                sample1 = samples[i]
                sample2 = samples[j]

                # Calculate i7 distance
                i7_dist = None
                if sample1.index1_sequence and sample2.index1_sequence:
                    i7_dist = hamming_distance(
                        sample1.index1_sequence, sample2.index1_sequence
                    )
                i7_distances[i][j] = i7_dist
                i7_distances[j][i] = i7_dist  # Symmetric

                # Calculate i5 distance
                i5_dist = None
                if sample1.index2_sequence and sample2.index2_sequence:
                    i5_dist = hamming_distance(
                        sample1.index2_sequence, sample2.index2_sequence
                    )
                i5_distances[i][j] = i5_dist
                i5_distances[j][i] = i5_dist  # Symmetric

                # Calculate combined distance (sum of i7 + i5)
                combined_dist = None
                if i7_dist is not None and i5_dist is not None:
                    combined_dist = i7_dist + i5_dist
                elif i7_dist is not None:
                    combined_dist = i7_dist
                elif i5_dist is not None:
                    combined_dist = i5_dist
                combined_distances[i][j] = combined_dist
                combined_distances[j][i] = combined_dist  # Symmetric

        return IndexDistanceMatrix(
            sample_ids=sample_ids,
            sample_names=sample_names,
            i7_distances=i7_distances,
            i5_distances=i5_distances,
            combined_distances=combined_distances,
        )
