"""The API answers as its description says, and holds its own limits
(review 2026-10-28, api).

The schema, which the API reference calls the authoritative description,
declared every error of the five file endpoints as text/plain (they answer
JSON) and the PDF as JSON too. An offset too large for MongoDB reached the
database. RFC 9110 makes the auth scheme case-insensitive, and "bearer"
was refused. The run list said nothing of caching while every file endpoint
says no-store. A run whose v1 sheet Mark Ready withheld, but whose manifest
still names one (only a hand edit makes that), was served the file by the
API while the run's page refused it. A token name the model was given was
kept whatever its length, and a negative expiry typed on Admin > API tokens
made a token that never expires.
"""

import bson

from seqsetup.models.api_token import ApiToken

from .api_helpers import _client, _run, _token

ORIGIN = {"Origin": "http://testserver"}
FILE_PATHS = ("samplesheet-v2", "samplesheet-v1", "json", "validation-report", "validation-pdf")


class TestTheSchema:
    """/api/openapi.json for the five file endpoints."""

    def _schema(self, app, ctx):
        tok = _token(ctx)
        return _client(app).get("/api/openapi.json",
                                headers={"Authorization": f"Bearer {tok}"}).json()

    def test_every_error_is_declared_as_json(self, fresh_app):
        app, ctx, _db = fresh_app
        schema = self._schema(app, ctx)
        for path in FILE_PATHS:
            for code, answer in schema["paths"][f"/runs/{{run_id}}/{path}"]["get"]["responses"].items():
                if code != "200" and code != "422":
                    assert list(answer["content"]) == ["application/json"], (path, code)

    def test_each_file_is_declared_as_what_it_is(self, fresh_app):
        app, ctx, _db = fresh_app
        schema = self._schema(app, ctx)
        declared = {path: list(schema["paths"][f"/runs/{{run_id}}/{path}"]["get"]["responses"]
                               ["200"]["content"]) for path in FILE_PATHS}
        assert declared == {"samplesheet-v2": ["text/csv"], "samplesheet-v1": ["text/csv"],
                            "json": ["application/json"], "validation-report": ["application/json"],
                            "validation-pdf": ["application/pdf"]}

    def test_a_missing_run_answers_json(self, fresh_app):
        app, ctx, _db = fresh_app
        tok = _token(ctx)
        answer = _client(app).get("/api/runs/no-such-run/samplesheet-v2",
                                  headers={"Authorization": f"Bearer {tok}"})
        assert answer.status_code == 404
        assert answer.headers["content-type"] == "application/json"


class TestTheRunList:
    def test_an_offset_mongodb_cannot_encode_is_refused(self, fresh_app):
        app, ctx, _db = fresh_app
        tok = _token(ctx)
        _run(ctx, "r1")
        answer = _client(app).get(f"/api/runs?offset={2 ** 63}",
                                  headers={"Authorization": f"Bearer {tok}"})
        assert answer.status_code == 422

    def test_the_largest_offset_still_encodes(self, fresh_app):
        from seqsetup.api.app import _MAX_OFFSET
        _app, ctx, _db = fresh_app
        pipeline = ctx.run_repo._listing_pipeline({"status": "ready"}, newest_first=True,
                                                  limit=50, skip=_MAX_OFFSET)
        bson.encode({"aggregate": "runs", "pipeline": pipeline, "cursor": {}})

    def test_the_list_says_no_store(self, fresh_app):
        app, ctx, _db = fresh_app
        tok = _token(ctx)
        _run(ctx, "r1")
        answer = _client(app).get("/api/runs", headers={"Authorization": f"Bearer {tok}"})
        assert answer.headers.get("cache-control") == "no-store"


class TestTheAuthScheme:
    def test_a_lower_case_scheme_is_accepted(self, fresh_app):
        app, ctx, _db = fresh_app
        tok = _token(ctx)
        assert _client(app).get("/api/runs", headers={"Authorization": f"bearer {tok}"}).status_code == 200

    def test_another_scheme_is_refused(self, fresh_app):
        app, ctx, _db = fresh_app
        tok = _token(ctx)
        assert _client(app).get("/api/runs", headers={"Authorization": f"Basic {tok}"}).status_code == 401


class TestAWithheldV1:
    def test_the_api_does_not_serve_a_v1_the_run_withheld(self, fresh_app):
        app, ctx, _db = fresh_app
        tok = _token(ctx)
        _run(ctx, "r1")
        run = ctx.run_repo.get_by_id("r1")
        run.samplesheet_v1_withheld = "a reason"
        ctx.run_repo.save(run)
        answer = _client(app).get("/api/runs/r1/samplesheet-v1",
                                  headers={"Authorization": f"Bearer {tok}"})
        assert answer.status_code == 404
        assert answer.json()["detail"] == "No v1 sheet for this run: a reason."


class TestTokens:
    def test_the_model_bounds_a_token_name(self):
        token = ApiToken(name="x" * 100_000)
        assert len(token.name) == 256
        token.name = "y" * 100_000
        assert len(token.name) == 256

    def test_a_negative_expiry_is_refused(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        answer = logged_in_client.post("/admin/api-tokens/create",
                                       data={"name": "typo", "expiry_days": "-90"}, headers=ORIGIN)
        assert answer.status_code == 422
        assert ctx.api_token_repo.list_all() == []

    def test_zero_still_means_never(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        logged_in_client.post("/admin/api-tokens/create",
                              data={"name": "forever", "expiry_days": "0"}, headers=ORIGIN)
        (token,) = ctx.api_token_repo.list_all()
        assert token.expires_at is None
