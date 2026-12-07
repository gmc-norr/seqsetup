"""What text may be written into a Sample Sheet.

One source for the rules that the config sync, Mark Ready and both Sample
Sheet writers apply.
"""

import re
import unicodedata

# A name written into the sheet's structure — a section header such as
# ``[BCLConvert_Settings]`` or the ``InstrumentPlatform`` line — as is. It is
# also the Sample ID alphabet, written only here: the check that refuses
# another Sample ID and the writers that write one exactly read this one rule
# (review 2026-10-28, code-health), so the two cannot drift apart.
PLAIN_NAME_RE = re.compile(r"[A-Za-z0-9_-]+")

# A software version written as is, e.g. ``4.3.6``.
PLAIN_VERSION_RE = re.compile(r"[A-Za-z0-9._-]+")

_SEPARATORS = frozenset("\u2028\u2029")

# Characters that draw nothing: every range of Unicode's
# Default_Ignorable_Code_Point (DerivedCoreProperties.txt: 17 ranges, 4,174
# code points) and the Braille blank. Most are Cf, which the category check
# below takes too; the rest are of other categories (the combining grapheme
# joiner, the Hangul and halfwidth fillers, the Khmer inherent vowels, the
# Mongolian and other variation selectors) or are assigned to nothing yet
# (U+2065, U+FFF0-FFF8, most of U+E0000-E0FFF), and a font draws nothing for
# those either. "D701" and "D701" + one of them were two names drawn alike
# (review 2026-10-28, config; the unassigned ones, outside review of 8d8afb8,
# finding 5).
_DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)
_DRAWS_NOTHING = frozenset(
    chr(code) for first, last in _DEFAULT_IGNORABLE for code in range(first, last + 1)
) | {"\u2800"}
_NAMES = {"\t": "tab"}


def hidden_characters(text: str | None) -> list[str]:
    """The distinct hidden characters in ``text``, in order of first
    appearance: control characters (Unicode category Cc), format characters
    (Cf: the zero-width space, byte-order mark, soft hyphen, and the
    direction marks and overrides, which can change the order a name is
    shown in), the Unicode line and paragraph separators, and the other
    characters that draw nothing (``_DRAWS_NOTHING``)."""
    return [
        c for c in dict.fromkeys(text or "")
        if unicodedata.category(c) in ("Cc", "Cf") or c in _SEPARATORS or c in _DRAWS_NOTHING
    ]


def refuse_hidden_characters(value: str, allow: str = "") -> None:
    """Raise ``ValueError`` if ``value`` holds a hidden character that is not
    in ``allow``. The message names the character codes only — the text can
    be patient data, and the error is logged."""
    bad = [c for c in hidden_characters(value) if c not in allow]
    if bad:
        raise ValueError(
            f"Hidden character ({describe(bad)}) cannot be written to the Sample Sheet"
        )


def starts_a_section(text: str) -> bool:
    """True if ``text`` begins with ``[`` (after any spaces). Written first on
    a line, it would start a new section of the Sample Sheet."""
    return text.lstrip().startswith("[")


def describe(chars: list[str]) -> str:
    """Character codes for a message: ``'U+0000, U+0009 (tab)'``."""
    parts = []
    for c in chars:
        code = f"U+{ord(c):04X}"
        parts.append(f"{code} ({_NAMES[c]})" if c in _NAMES else code)
    return ", ".join(parts)


# The two columns BCL Convert reads the number of index mismatches from, as
# a Settings entry and per sample.
MISMATCH_COLUMNS = ("BarcodeMismatchesIndex1", "BarcodeMismatchesIndex2")

# Names SeqSetup fills or reads itself, in the one spelling it uses. Another
# spelling of one of them is refused (spec §1 problem 7). They live here, not
# beside the sheet plan, because the profile rules and the settings command
# use them, and the sheet plan's imports run the instrument start-up.
SPELLED_SETTINGS_ANY = ("SoftwareVersion",)
# Columns the writer fills from the sample in every application's section
# (spec 2026-10-12 batch 2, 2b): another spelling would get the profile's Data
# default in every row instead of each sample's own value.
SPELLED_COLUMNS_ANY = ("Sample_Project", "Sample_Name")
SPELLED_COLUMNS_BCLCONVERT = (
    "Sample_ID", "Lane", "Index", "Index2", "OverrideCycles",
    "BarcodeMismatchesIndex1", "BarcodeMismatchesIndex2",
)
SPELLED_SETTINGS_BCLCONVERT = (
    "BarcodeMismatchesIndex1", "BarcodeMismatchesIndex2",
    "NoLaneSplitting", "CreateFastqForIndexReads", "AdapterBehavior",
)

# BCL Convert settings that change how it reads the i5 or the OverrideCycles
# SeqSetup writes. A BCLConvert profile's Settings may not set them (spec
# 2026-10-04 group A2, §2). Compared ignoring case.
I5_RULE_SETTINGS = (
    "OverrideCycles", "OverrideReads",
    "RunInfoIndex2ReverseComplement", "Index2ColumnReverseComplement",
    # It would put "the i5s are forward" back on a sheet that writes them
    # reversed (spec 2026-10-10 later list slice 1, §3).
    "IndexOrientation",
)


def is_i5_rule_setting(name) -> bool:
    return str(name).lower() in {setting.lower() for setting in I5_RULE_SETTINGS}


def is_allowed_mismatch(value, per_sample: bool) -> bool:
    """True for a mismatch value BCL Convert accepts: 0, 1 or 2, as a whole
    number or as text. A per-sample value (a profile's Data default) may also
    be blank or ``na``: Illumina's DRAGEN sample sheet guide says a setting
    that does not apply to a sample "must be blank or na". ``true`` and
    ``false`` are refused: Python counts true as 1."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value in (0, 1, 2)
    if isinstance(value, str):
        return value in ("0", "1", "2") or (per_sample and value in ("", "na"))
    return False
