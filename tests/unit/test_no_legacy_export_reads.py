"""Export readers must use file records rather than retired inline fields."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "seqsetup"
TOOLS = ROOT / "tools"
LEGACY = re.compile(r"generated_(?:samplesheet|json|validation)")


def test_no_application_code_reads_or_writes_retired_inline_exports():
    paths = sorted(SRC.rglob("*.py")) + sorted(SRC.rglob("*.html")) + sorted(TOOLS.glob("*.py"))
    hits = [
        f"{path.relative_to(ROOT)}:{number}: {line.strip()}"
        for path in paths
        for number, line in enumerate(path.read_text().splitlines(), start=1)
        if LEGACY.search(line)
    ]
    assert hits == []


class TestEveryKindIsRequiredExceptTheV1Sheet:
    def test_the_four_always_required_kinds_are_the_other_four(self):
        from seqsetup.models.sequencing_run import EXPORT_KINDS
        from seqsetup.services.run_exports import _ALWAYS_REQUIRED
        assert set(_ALWAYS_REQUIRED) == set(EXPORT_KINDS) - {"samplesheet_v1"}

    def test_every_kind_has_a_label_for_a_message(self):
        from seqsetup.models.sequencing_run import EXPORT_KINDS
        from seqsetup.services.run_exports import EXPORT_LABELS
        assert set(EXPORT_LABELS) == set(EXPORT_KINDS)
