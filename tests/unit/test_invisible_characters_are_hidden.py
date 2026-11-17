"""Characters that draw nothing are hidden characters (review 2026-10-28,
config).

``hidden_characters`` took Cc/Cf and U+2028/U+2029 only, so other characters
that draw nothing passed every name rule: the combining grapheme joiner and
the variation selectors (Mn), the Hangul fillers (Lo) and the Braille blank
(So). A kit took "D701" and "D701" + one of them as two pairs drawn alike, and
an instrument file two flow cells both drawn "10B", one with 8 lanes and one
with 1. They are now hidden characters everywhere the rule is used.
"""

import pytest

from seqsetup.input_rules.instruments import check_synced_instrument_file
from seqsetup.input_rules.profiles import check_test_profile_file
from seqsetup.models.index import IndexMode
from seqsetup.services.index_parser import IndexParser, KitFileRefused
from seqsetup.services.index_validator import IndexValidator
from seqsetup.services.sheet_text import hidden_characters

INVISIBLE = ["\u034f", "\ufe0f", "\u3164", "\u2800"]

# Unicode's default-ignorable characters outside Cc/Cf, and the Braille blank.
DRAWS_NOTHING = ["\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u180b", "\u180f",
                 "\u3164", "\ufe00", "\ufe0f", "\uffa0", "\U000e0100", "\U000e01ef",
                 "\u2800"]


class TestHiddenCharactersIncludeTheOnesThatDrawNothing:
    """The one rule every name, sample text and sheet check uses."""

    @pytest.mark.parametrize("ch", DRAWS_NOTHING)
    def test_a_character_that_draws_nothing_is_hidden(self, ch):
        assert hidden_characters(f"D701{ch}") == [ch]

    @pytest.mark.parametrize("text", ["D701", "Kit 2.0", "Åsa-Ölund", "naïve", "10B"])
    def test_ordinary_text_holds_none(self, text):
        assert hidden_characters(text) == []


def _test_yaml(name: str) -> str:
    return (
        "TestType: WGS\n"
        f'TestName: "{name}"\n'
        "Description: d\n"
        'Version: "1.0.0"\n'
        "TestApplicationProfiles:\n"
        "  OnInstrument:\n"
        "    - ApplicationProfileName: P\n"
        '      ApplicationProfileVersion: "1.0.0"\n'
    )


class TestInvisibleCharactersInNames:
    """A name holding a character that draws nothing reads as another name."""

    @pytest.mark.parametrize("ch", INVISIBLE)
    def test_kit_csv_two_pairs_reading_alike_are_refused(self, ch):
        csv = ("name,index,index2\n"
               "D701,ATTACTCG,TATAGCCT\n"
               f"D701{ch},GGGGGGGG,CCCCCCCC\n")
        try:
            kit = IndexParser.parse_from_content(
                csv, "k.csv", index_mode=IndexMode.UNIQUE_DUAL,
                kit_name="K", kit_version="1.0")
        except KitFileRefused:
            return
        assert not IndexValidator.validate(kit).is_valid, (
            f"two pairs both drawn as D701 were accepted: {[p.name for p in kit.index_pairs]!r}")

    @pytest.mark.parametrize("ch", INVISIBLE)
    def test_test_name_with_an_invisible_character_is_refused(self, ch):
        result = check_test_profile_file(_test_yaml(f"WGS{ch}"), "Wgs2.yaml")
        assert not result.ok, "a TestName that reads as 'WGS' but is not 'WGS' was accepted"

    @pytest.mark.parametrize("ch", INVISIBLE)
    def test_flowcell_name_with_an_invisible_character_is_refused(self, ch):
        text = (
            'version: "1.0.0"\n'
            "name: NovaSeq X Series\n"
            "samplesheet_name: NovaSeqXSeries\n"
            "chemistry_type: 4-color\n"
            "has_dragen_onboard: true\n"
            "i5_workflows:\n"
            "  - name: Standard\n"
            "    i5_read_orientation: forward\n"
            "runinfo_marks_i5_reversed: false\n"
            "color_balance_enabled: false\n"
            "onboard_applications: {}\n"
            "flowcells:\n"
            '  "10B":\n'
            "    lanes: 8\n"
            "    reagent_kits: [300]\n"
            f'  "10B{ch}":\n'
            "    lanes: 1\n"
            "    reagent_kits: [300]\n"
        )
        result = check_synced_instrument_file(text, "x.yaml")
        assert not result.ok, "two flow cells both drawn as 10B (8 lanes and 1 lane) were accepted"
