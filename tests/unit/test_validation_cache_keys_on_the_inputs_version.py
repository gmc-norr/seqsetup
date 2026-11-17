"""A check that ran while the settings changed is not served afterwards
(review 2026-10-28, tests-health RC1).

clear_validation_cache() empties the cache and bumps the inputs version. A
validate_run that started before it, and stores its result after it, stores
under the old version, which no later call asks for. Without the version in
the key the late result -- checked against the old settings -- was served to
every later call for that run until the run itself changed, and no test saw
it.
"""

from datetime import datetime

from seqsetup.models.sequencing_run import SequencingRun
from seqsetup.models.validation import ValidationResult
from seqsetup.services.validation import ValidationService, clear_validation_cache


def test_a_result_stored_after_the_settings_changed_is_not_served(monkeypatch):
    clear_validation_cache()
    run = SequencingRun(id="rc1", run_name="RC1", updated_at=datetime(2026, 10, 28, 12, 0))
    computed = []

    def uncached(cls, run, *repos):
        computed.append(len(computed))
        if len(computed) == 1:
            clear_validation_cache()   # a sync lands while this check runs
        return ValidationResult(duplicate_sample_ids=[], index_collision_groups=[], distance_matrices={})

    monkeypatch.setattr(ValidationService, "_validate_run_uncached", classmethod(uncached))
    first = ValidationService.validate_run(run)
    second = ValidationService.validate_run(run)
    assert computed == [0, 1], "the result checked against the old settings was served again"
    assert first is not second
    clear_validation_cache()


def test_an_unchanged_run_with_unchanged_settings_is_served_from_the_cache(monkeypatch):
    clear_validation_cache()
    run = SequencingRun(id="rc1b", run_name="RC1", updated_at=datetime(2026, 10, 28, 12, 0))
    computed = []

    def uncached(cls, run, *repos):
        computed.append(1)
        return ValidationResult(duplicate_sample_ids=[], index_collision_groups=[], distance_matrices={})

    monkeypatch.setattr(ValidationService, "_validate_run_uncached", classmethod(uncached))
    assert ValidationService.validate_run(run) is ValidationService.validate_run(run)
    assert computed == [1]
    clear_validation_cache()
