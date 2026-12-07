"""Characters that draw nothing are hidden characters (review 2026-10-28,
config).

``hidden_characters`` took Cc/Cf and U+2028/U+2029 only, so other characters
that draw nothing passed every name rule: the combining grapheme joiner and
the variation selectors (Mn), the Hangul fillers (Lo) and the Braille blank
(So). A kit took "D701" and "D701" + one of them as two pairs drawn alike, and
an instrument file two flow cells both drawn "10B", one with 8 lanes and one
with 1. They are now hidden characters everywhere the rule is used.

The list written then left out the default-ignorable code points that nothing
is assigned to yet (U+2065, U+FFF0-FFF8, most of U+E0000-E0FFF): "A1" and
"A1" + U+2065 were two index names drawn alike (outside review of 8d8afb8,
finding 5). The rule now holds every range of the property.
"""

import pytest

from seqsetup.input_rules.instruments import check_synced_instrument_file
from seqsetup.input_rules.profiles import check_test_profile_file
from seqsetup.models.index import IndexMode
from seqsetup.services.index_parser import IndexParser, KitFileRefused
from seqsetup.services.index_validator import IndexValidator
from seqsetup.services.sheet_text import hidden_characters

INVISIBLE = ["\u034f", "\ufe0f", "\u3164", "\u2800", "\u2065"]

# Unicode's default-ignorable characters outside Cc/Cf, and the Braille blank.
DRAWS_NOTHING = ["\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u180b", "\u180f",
                 "\u3164", "\ufe00", "\ufe0f", "\uffa0", "\U000e0100", "\U000e01ef",
                 "\u2800"]


# Unicode's Default_Ignorable_Code_Point, every range (DerivedCoreProperties.txt;
# the same 17 ranges and 4,174 code points as Perl's Unicode 15 tables give
# for \p{Default_Ignorable_Code_Point}), written here apart from the rule's own.
DEFAULT_IGNORABLE = [
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
]


class TestEveryDefaultIgnorableCodePointIsHidden:
    """Also the ones nothing is assigned to yet: a font draws nothing for
    them either."""

    def test_the_table_here_is_the_whole_property(self):
        assert sum(last - first + 1 for first, last in DEFAULT_IGNORABLE) == 4174

    def test_each_one_is_hidden(self):
        missed = [f"U+{c:04X}" for first, last in DEFAULT_IGNORABLE for c in range(first, last + 1)
                  if hidden_characters(f"A1{chr(c)}") != [chr(c)]]
        assert missed == []

    @pytest.mark.parametrize("ch", ["\u2065", "\ufff0", "\ufff8", "\U000e0000", "\U000e0002",
                                    "\U000e0080", "\U000e01f0", "\U000e0fff"])
    def test_one_nothing_is_assigned_to_is_hidden(self, ch):
        assert hidden_characters(f"A1{ch}") == [ch]

    @pytest.mark.parametrize("ch", ["\uffef", "\ufffc", "\ufffd", "\U000e1000", "\u2e5e", "\u00ae"])
    def test_a_neighbour_outside_the_property_is_not(self, ch):
        """Control: the rule is the property, not every unassigned code point."""
        assert hidden_characters(f"A1{ch}") == []

    def test_two_index_names_drawn_alike_are_refused(self):
        csv = ("name,index,index2\n"
               "A1,ATTACTCG,TATAGCCT\n"
               "A1\u2065,GGGGGGGG,CCCCCCCC\n")
        with pytest.raises(KitFileRefused):
            IndexParser.parse_from_content(
                csv, "k.csv", index_mode=IndexMode.UNIQUE_DUAL, kit_name="K", kit_version="1.0")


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
