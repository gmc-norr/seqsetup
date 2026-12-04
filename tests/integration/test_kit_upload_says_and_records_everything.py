"""The kit upload says what its checks found and audits every outcome
(review 2026-10-28, ui-pages).

A kit whose two pairs carry the same sequences was saved with the check's
warning ("indistinguishable at demultiplexing") lost on the way to the list
page; the kit's own page now always shows its warnings, and an upload with
warnings lands there. The help said the Index mode picked on the form is used
over the file's index_mode, but a file naming another mode is refused. And a
kit the checks refused, or one whose name and version already exist, wrote no
audit row, though every other outcome did.
"""

import html

ORIGIN = {"Origin": "http://testserver", "HX-Request": "true"}

SAME_SEQUENCES = (b"name,index,index2\n"
                  b"D701,ACGTACGT,TTGGCCAA\n"
                  b"D702,ACGTACGT,TTGGCCAA\n")
CSV_KIT = (b"name,index,index2\n"
           b"D701,ACGTACGT,TTGGCCAA\n"
           b"D702,CAGTCAGT,AACCGGTT\n")


def _upload(client, content, filename="k.csv", **boxes):
    return client.post("/indexes/upload", data={"index_mode": "unique_dual", **boxes},
                       files={"index_file": (filename, content, "text/plain")},
                       headers=ORIGIN)


class TestWarningsReachTheAdmin:
    """Two pairs with the same i7 and i5."""

    def test_the_upload_lands_on_the_kits_page(self, logged_in_client, fresh_app):
        answer = _upload(logged_in_client, SAME_SEQUENCES, kit_name="Twin kit", kit_version="1.0")
        assert answer.headers.get("HX-Redirect") == "/indexes/detail/Twin%20kit/1.0"

    def test_the_kits_page_shows_the_warning(self, logged_in_client, fresh_app):
        _upload(logged_in_client, SAME_SEQUENCES, kit_name="Twin kit", kit_version="1.0")
        page = html.unescape(logged_in_client.get("/indexes/detail/Twin%20kit/1.0").text)
        assert "indistinguishable at demultiplexing" in page

    def test_a_kit_with_no_warning_lands_on_the_list(self, logged_in_client, fresh_app):
        answer = _upload(logged_in_client, CSV_KIT, kit_name="Plain kit", kit_version="1.0")
        assert answer.headers.get("HX-Redirect") == "/indexes"
        page = logged_in_client.get("/indexes/detail/Plain%20kit/1.0").text
        assert "indistinguishable" not in page


class TestTheHelpSaysWhatTheUploadDoes:
    def test_the_help_says_another_mode_is_refused(self, logged_in_client):
        page = logged_in_client.get("/indexes/import").text
        assert "is used, not the file" not in page
        assert "a file whose <code>index_mode</code> names another mode is refused" in page


class TestEveryOutcomeIsAudited:
    """One index_kit.upload row per upload, refused or saved."""

    def _rows(self, db):
        return [(row["outcome"], row["details"].get("reason"))
                for row in db["audit_events"].find({"event": "index_kit.upload"})]

    def test_a_kit_the_checks_refuse(self, logged_in_client, fresh_app):
        _app, _ctx, db = fresh_app
        _upload(logged_in_client, CSV_KIT, kit_name="Cyc", kit_version="1.0",
                default_index1_override="I6")
        assert self._rows(db) == [("failure", "kit_checks_failed")]

    def test_a_name_and_version_that_exist(self, logged_in_client, fresh_app):
        _app, _ctx, db = fresh_app
        _upload(logged_in_client, CSV_KIT, kit_name="Dup", kit_version="1.0")
        _upload(logged_in_client, CSV_KIT, kit_name="Dup", kit_version="1.0")
        assert self._rows(db) == [("success", None), ("failure", "kit_exists")]

    def test_a_file_too_large(self, logged_in_client, fresh_app):
        _app, _ctx, db = fresh_app
        big = CSV_KIT + b"".join(b"X%07d,ACGTACGT,TTGGCCAA\n" % k for k in range(40000))
        assert len(big) > 1024 * 1024
        _upload(logged_in_client, big, kit_name="Big", kit_version="1.0")
        assert self._rows(db) == [("failure", "file_too_large")]


class TestAnUploadWithNoFile:
    """The guide said every upload is recorded, saved or refused. A file part
    with no file name reached the route, which refused it with no audit row;
    a request with no file part at all is refused before the route runs
    (outside review of 8d8afb8, finding 9). The first is now recorded, and
    the guide says the second is not."""

    def _rows(self, db):
        return [(row["outcome"], row["details"].get("reason"))
                for row in db["audit_events"].find({"event": "index_kit.upload"})]

    def test_a_file_part_with_no_file_name_is_recorded(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        body = (b'--X\r\nContent-Disposition: form-data; name="index_mode"\r\n\r\nunique_dual\r\n'
                b'--X\r\nContent-Disposition: form-data; name="index_file"; filename=""\r\n'
                b'Content-Type: text/plain\r\n\r\n' + CSV_KIT + b'\r\n--X--\r\n')
        answer = logged_in_client.post(
            "/indexes/upload", content=body,
            headers={**ORIGIN, "Content-Type": "multipart/form-data; boundary=X"})
        assert "Please select a file to import." in answer.text, (answer.status_code, answer.text[:200])
        assert self._rows(db) == [("failure", "no_file")]
        assert ctx.index_kit_repo.list_all() == []

    def test_a_request_with_no_file_part_is_refused_before_the_route(self, logged_in_client, fresh_app):
        """Not an upload of anything: 422, and no row, as the guide says."""
        from pathlib import Path

        _app, ctx, db = fresh_app
        for sent in ({"index_mode": "unique_dual"},
                     {"index_mode": "unique_dual", "index_file": "text, not a file"}):
            answer = logged_in_client.post("/indexes/upload", data=sent, headers=ORIGIN)
            assert answer.status_code == 422, sent
        assert self._rows(db) == []
        assert ctx.index_kit_repo.list_all() == []
        guide = " ".join((Path(__file__).resolve().parents[2] / "docs" / "admin-guide"
                          / "index-kits.rst").read_text(encoding="utf-8").split())
        assert "Every upload of a file is recorded" in guide
        assert "A request that carries no file at all" in guide and "is not recorded" in guide


class TestAKitStoredWithAnAddedZero:
    """Before 8d8afb8 an uploaded ``version: "2"`` was stored as ``2.0``. A
    name and version are compared as written, so the same file uploaded
    again is a second kit, ``2`` (outside review of 8d8afb8, finding 4).
    Nothing is in production with such a kit, so nothing is converted; the
    guide says what happens."""

    KIT = (b"name: Lab Kit\n"
           b'version: "2"\n'
           b"index_mode: single\n"
           b"i7_indexes:\n"
           b"  - name: A1\n"
           b"    sequence: ACGTACGT\n")

    def test_the_same_file_again_is_a_second_kit_and_the_guide_says_so(
            self, logged_in_client, fresh_app):
        from pathlib import Path

        from seqsetup.models.index import IndexMode
        from seqsetup.services.index_parser import IndexParser

        _app, ctx, _db = fresh_app
        older = IndexParser.parse_from_content(self.KIT.decode(), "lab.yaml",
                                               index_mode=IndexMode.SINGLE)
        older.version = "2.0"          # as the upload stored it then
        ctx.index_kit_repo.save(older)

        answer = logged_in_client.post(
            "/indexes/upload", data={"index_mode": "single"},
            files={"index_file": ("lab.yaml", self.KIT, "text/plain")}, headers=ORIGIN)

        assert answer.headers.get("HX-Redirect"), answer.text[:300]
        assert sorted(kit.kit_id for kit in ctx.index_kit_repo.list_all()) == [
            "Lab Kit:2", "Lab Kit:2.0"]
        guide = " ".join((Path(__file__).resolve().parents[2] / "docs" / "admin-guide"
                          / "index-kits.rst").read_text(encoding="utf-8").split())
        assert "uploading the same file again stores a second kit" in guide
