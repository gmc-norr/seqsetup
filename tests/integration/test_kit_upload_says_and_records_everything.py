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
        assert "Every upload SeqSetup checks is recorded" in guide
        assert "no file at all, text where the file should be" in guide


class TestARequestRefusedBeforeTheKitChecks:
    """The guide said every upload of a file is recorded. A good kit file
    sent with one of the form's boxes as a file part is refused before the
    route runs, 422, with no row; so is a request over the 2 MB every request
    is held to, 413 (outside review of 1ce4689, finding 6). Neither is read,
    and the guide now says which requests are recorded: the ones SeqSetup
    starts to check."""

    def _rows(self, db):
        return [(row["outcome"], row["details"].get("reason"))
                for row in db["audit_events"].find({"event": "index_kit.upload"})]

    def test_a_good_file_with_a_box_sent_as_a_file_is_not_recorded(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        answer = logged_in_client.post(
            "/indexes/upload", data={"index_mode": "unique_dual", "kit_version": "1.0"},
            files={"index_file": ("k.csv", CSV_KIT, "text/csv"),
                   "kit_name": ("name.txt", b"K", "text/plain")},
            headers=ORIGIN)
        assert answer.status_code == 422, answer.text[:200]
        assert self._rows(db) == []
        assert ctx.index_kit_repo.list_all() == []

    def test_the_same_file_with_its_boxes_as_text_is_recorded(self, logged_in_client, fresh_app):
        """Control: the request above fails for its form, not for its file."""
        _app, ctx, db = fresh_app
        _upload(logged_in_client, CSV_KIT, kit_name="K", kit_version="1.0")
        assert self._rows(db) == [("success", None)]
        assert [kit.kit_id for kit in ctx.index_kit_repo.list_all()] == ["K:1.0"]

    def test_a_request_over_the_request_limit_is_not_recorded(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        too_big = CSV_KIT + b"#" * (2 * 1024 * 1024)
        answer = logged_in_client.post(
            "/indexes/upload", data={"index_mode": "unique_dual"},
            files={"index_file": ("k.csv", too_big, "text/csv")}, headers=ORIGIN)
        assert answer.status_code == 413, answer.text[:200]
        assert self._rows(db) == []
        assert ctx.index_kit_repo.list_all() == []

    def test_a_file_over_its_own_cap_and_under_that_limit_is_recorded(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        over_the_cap = CSV_KIT + b"#" * (1024 * 1024 + 1)
        answer = _upload(logged_in_client, over_the_cap, kit_name="K", kit_version="1.0")
        assert "File too large" in answer.text, answer.text[:200]
        assert self._rows(db) == [("failure", "file_too_large")]

    def test_the_guide_says_which_requests_are_not_recorded(self):
        from pathlib import Path

        guide = " ".join((Path(__file__).resolve().parents[2] / "docs" / "admin-guide"
                          / "index-kits.rst").read_text(encoding="utf-8").split())
        assert "Every upload of a file is recorded" not in guide
        assert "A request refused before those checks is **not recorded**" in guide
        assert "a file where one of the form's boxes should be" in guide
        assert "``Content Too Large``" in guide

    def test_the_guide_says_an_unexpected_error_is_not_recorded(self):
        """An upload that breaks off while its file is read reaches the route
        and answers 500 with no row; the guide said every upload SeqSetup
        starts to check is recorded (outside review of 5e657ee, finding 6)."""
        from pathlib import Path

        guide = " ".join((Path(__file__).resolve().parents[2] / "docs" / "admin-guide"
                          / "index-kits.rst").read_text(encoding="utf-8").split())
        assert "Every upload SeqSetup starts to check is recorded" not in guide
        assert "An upload stopped by an unexpected error" in guide
        assert "the container log" in guide


class TestADatabaseErrorDuringTheUpload:
    """A database error at the kit's save was caught with the file's parse
    errors: the answer was 200 "Failed to parse file" and the row said
    failure, though the save may have been applied -- the kit was then in
    the library. The guide said such an error is a 500 with no row (outside
    review of 4f97744, finding 2). The database calls are no longer read as
    the file's fault: an error at the save answers 500 with a row whose
    outcome is unknown; one before it, 500 and no row."""

    def _rows(self, db):
        return [(row["outcome"], row["details"].get("reason"))
                for row in db["audit_events"].find({"event": "index_kit.upload"})]

    def _client(self, logged_in_client):
        from starlette.testclient import TestClient

        return TestClient(logged_in_client.app, base_url="http://testserver",
                          raise_server_exceptions=False, cookies=logged_in_client.cookies)

    def test_a_save_applied_but_not_confirmed_is_recorded_as_unknown(
            self, logged_in_client, fresh_app, monkeypatch):
        _app, ctx, db = fresh_app
        real_save = ctx.index_kit_repo.save

        def applied_then_lost(kit):
            real_save(kit)
            raise RuntimeError("the server went away")

        monkeypatch.setattr(ctx.index_kit_repo, "save", applied_then_lost)
        from seqsetup.services.validation import validation_inputs_version
        checks_before = validation_inputs_version()

        answer = _upload(self._client(logged_in_client), CSV_KIT, kit_name="K", kit_version="1.0")

        assert answer.status_code == 500, answer.text[:300]
        assert "Failed to parse file" not in answer.text
        assert [kit.kit_id for kit in ctx.index_kit_repo.list_all()] == ["K:1.0"]
        assert self._rows(db) == [("unknown", "kit_save_unconfirmed")]
        # The kit may be stored, so the checks' cache must not keep a
        # result from before it.
        assert validation_inputs_version() != checks_before

    def test_an_error_before_the_save_is_not_recorded(self, logged_in_client, fresh_app, monkeypatch):
        _app, ctx, db = fresh_app

        def no_answer(*args, **kwargs):
            raise RuntimeError("the server went away")

        monkeypatch.setattr(ctx.index_kit_repo, "exists", no_answer)

        answer = _upload(self._client(logged_in_client), CSV_KIT, kit_name="K", kit_version="1.0")

        assert answer.status_code == 500, answer.text[:300]
        assert self._rows(db) == []
        assert ctx.index_kit_repo.list_all() == []

    def test_a_file_that_does_not_parse_is_still_its_own_fault(self, logged_in_client, fresh_app):
        """Control: the file's own errors keep their answer and row."""
        _app, _ctx, db = fresh_app
        answer = _upload(logged_in_client, b"\xff\xfe not text", kit_name="K", kit_version="1.0")
        assert answer.status_code == 200, answer.text[:300]
        assert self._rows(db) and self._rows(db)[0][0] == "failure"

    def test_the_guides_say_so(self):
        from pathlib import Path

        docs = Path(__file__).resolve().parents[2] / "docs" / "admin-guide"
        kits = " ".join((docs / "index-kits.rst").read_text(encoding="utf-8").split())
        trail = " ".join((docs / "audit-trail.rst").read_text(encoding="utf-8").split())
        assert "``kit_save_unconfirmed``" in kits
        assert "``kit_save_unconfirmed``" in trail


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
