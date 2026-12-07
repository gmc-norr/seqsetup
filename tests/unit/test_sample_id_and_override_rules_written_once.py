"""The Sample ID alphabet and the override pattern rule are each written
once (review 2026-10-28, code-health).

The check that refuses a Sample ID outside [A-Za-z0-9_-] and the writers that
put such an ID in the sheet exactly, without the formula guard's "'", each
held their own copy of the alphabet, and nothing reads the sheet back: a copy
changed in one place would put an ID in the sheet as another ID with no
check failing. The Sample and kit override pattern rule was written twice
too. Each is now one rule, and a second copy fails this test.
"""

import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "seqsetup"


def _files_writing(pattern: str) -> list[str]:
    rule = re.compile(pattern)
    return sorted(str(path.relative_to(SRC)) for path in SRC.rglob("*.py")
                  if rule.search(path.read_text(encoding="utf-8")))


def test_the_sample_id_alphabet_is_written_once():
    assert _files_writing(r"\[A-Za-z0-9_\\?-\]") == ["services/sheet_text.py"]


def test_the_override_pattern_rule_is_written_once():
    assert _files_writing(r"\[YIUN0-9\*\]") == ["models/index.py"]


def test_the_check_and_the_writers_read_one_rule():
    from seqsetup.services import samplesheet_v1_exporter, samplesheet_v2_exporter, sheet_text
    from seqsetup.services.validation import ValidationService
    assert ValidationService._SAMPLE_ID_PATTERN is sheet_text.PLAIN_NAME_RE
    assert samplesheet_v1_exporter._PLAIN_IDENTIFIER_RE is sheet_text.PLAIN_NAME_RE
    assert samplesheet_v2_exporter._PLAIN_IDENTIFIER_RE is sheet_text.PLAIN_NAME_RE
