"""Apply an index assignment and its kit settings consistently."""

from ..models.index import Index, IndexKit, IndexPair
from ..models.sample import Sample
from ..models.sequencing_run import SequencingRun
from .cycle_calculator import CycleCalculator


def update_override_cycles(sample, run) -> None:
    """Recalculate override cycles for a sample from run configuration."""
    if run.run_cycles and sample.has_index:
        CycleCalculator.populate_index_override_patterns(sample, run.run_cycles)
        sample.override_cycles = CycleCalculator.calculate_override_cycles(
            sample, run.run_cycles
        )


def apply_kit_defaults(sample: Sample, kit: IndexKit, slot: str) -> None:
    """Give the sample the kit's own settings for what was just assigned
    (``slot``: "pair", "i7" or "i5"): None where the kit has none, never
    the last kit's value. Then a setting whose index is gone is emptied
    (review DI-09; spec 2026-10-03 group A1, §2)."""
    if slot not in ("pair", "i7", "i5"):
        raise ValueError(f"unknown index slot {slot!r}")
    if slot in ("pair", "i7"):
        sample.index1_cycles = kit.default_index1_cycles
    if slot in ("pair", "i5"):
        sample.index2_cycles = kit.default_index2_cycles
    sample.read1_override_pattern = kit.default_read1_override or None
    sample.read2_override_pattern = kit.default_read2_override or None
    sample.drop_kit_settings_without_index()


def assign_index(run: SequencingRun, sample: Sample, index: Index | IndexPair,
                 kit: IndexKit, slot: str) -> None:
    """Assign an already-resolved index after the route's batch checks pass."""
    if slot == "pair":
        run.assign_index_pair_to_sample(sample.id, index)
    elif slot == "i7":
        run.assign_index1_to_sample(sample.id, index)
    elif slot == "i5":
        run.assign_index2_to_sample(sample.id, index)
    else:
        raise ValueError(f"unknown index slot {slot!r}")
    sample.index_kit_name = kit.name
    apply_kit_defaults(sample, kit, slot)
    update_override_cycles(sample, run)
