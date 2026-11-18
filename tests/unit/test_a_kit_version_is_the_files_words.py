"""A kit's version is stored as its file writes it, whichever way the file
comes in.

The upload wrote a SeqSetup YAML's ``version: "2"`` as ``2.0`` while the
config sync stored the same file as ``2``, so one file was two kits --
``Lab Kit:2.0`` and ``Lab Kit:2`` -- and the sync's refusal of a file that
names a kit uploaded through SeqSetup, which compares the stored ids, did not
see them as one (review 2026-10-28, config). The Kit version box was already
kept as typed, so the upload itself had two answers for one version.
"""

from seqsetup.input_rules.kits import build_kit
from seqsetup.models.index import IndexMode
from seqsetup.services.index_kit_sync_parser import IndexKitSyncParser
from seqsetup.services.index_parser import IndexParser

KIT = (
    "name: Lab Kit\n"
    'version: "2"\n'
    "index_mode: single\n"
    "i7_indexes:\n"
    "  - name: A1\n"
    "    sequence: ACGTACGT\n"
)

CSV = "name,index\nA1,ACGTACGT\n"


class TestAKitVersionIsTheFilesWords:
    """One number is a whole version: nothing adds ``.0`` to it."""

    def test_an_uploaded_file_keeps_its_version_as_written(self):
        kit = IndexParser.parse_from_content(KIT, "lab.yaml", index_mode=IndexMode.SINGLE)

        assert kit.version == "2"

    def test_upload_and_sync_give_one_file_one_identity(self):
        uploaded = IndexParser.parse_from_content(KIT, "lab.yaml", index_mode=IndexMode.SINGLE)
        checked = IndexKitSyncParser.check(KIT, "index_kits/lab.yaml")
        assert checked.ok
        synced = build_kit(checked.value, created_by="github_sync", source="github")

        assert uploaded.kit_id == synced.kit_id == "Lab Kit:2"

    def test_the_file_and_the_box_give_one_version(self):
        from_file = IndexParser.parse_from_content(KIT, "lab.yaml", index_mode=IndexMode.SINGLE)
        from_box = IndexParser.parse_from_content(
            CSV, "lab.csv", index_mode=IndexMode.SINGLE, kit_name="Lab Kit", kit_version="2")

        assert from_file.kit_id == from_box.kit_id
