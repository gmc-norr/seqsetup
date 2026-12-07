"""An empty or "na" mismatch cell counts as 1 in the checks (review
2026-10-28, tests-health W07).

BCL Convert reads an empty BarcodeMismatchesIndex cell as its default, 1, so
the collision checks must compare that sample's index with 1 too. The tests
saw the problem raised for such a cell, but not the number the checks used:
the plan giving it 0 -- which hides every collision at distance 1 or 2 --
passed the whole suite.
"""

import pytest

from .test_sheet_plan import _app, _dragen, _plan, _run, _sample, _wgs


def _numbers(profile, sample):
    plan = _plan(_run(sample), [profile, _dragen("GermX")], _wgs()[1])
    return plan.mismatches[(sample.id, 1)], plan.mismatches[(sample.id, 2)]


class TestTheNumberOfAnEmptyCell:
    """The sample has no number of its own; the profile's Data default is empty."""

    @pytest.mark.parametrize("default", ["", "na"])
    def test_with_an_index_it_is_one(self, default):
        profile = _app("BCLX", data={"BarcodeMismatchesIndex1": default,
                                     "BarcodeMismatchesIndex2": 2})
        sample = _sample("S1")
        sample.barcode_mismatches_index1 = None
        sample.barcode_mismatches_index2 = None
        assert _numbers(profile, sample) == (1, 2)

    @pytest.mark.parametrize("default", ["", "na"])
    def test_without_the_index_it_is_one(self, default):
        profile = _app("BCLX", data={"BarcodeMismatchesIndex1": 0,
                                     "BarcodeMismatchesIndex2": default})
        sample = _sample("S1", i5=None)
        sample.barcode_mismatches_index1 = None
        sample.barcode_mismatches_index2 = None
        assert _numbers(profile, sample) == (0, 1)
