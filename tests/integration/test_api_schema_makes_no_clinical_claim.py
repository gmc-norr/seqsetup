"""The API schema makes no clinical claim (review 2026-10-28, ui-pages).

docs/api-reference/runs.rst calls /api/openapi.json the authoritative
description of the API, and public text says nothing about clinical use; the
run list's model said a token-holder "should not bulk-dump finalized clinical
content". It now says run content.
"""

import re

import pytest

from seqsetup.models.api_token import ApiToken


@pytest.fixture
def bearer(fresh_app):
    _app, ctx, _db = fresh_app
    plaintext = ApiToken.generate_token()
    token_hash, prefix = ApiToken.hash_token(plaintext)
    ctx.api_token_repo.save(ApiToken(name="probe", token_hash=token_hash, token_prefix=prefix))
    return {"Authorization": f"Bearer {plaintext}"}


def test_the_api_schema_does_not_call_the_work_clinical(client, bearer):
    text = client.get("/api/openapi.json", headers=bearer).text
    hits = re.findall(r".{60}clinical.{30}", text)
    assert not hits
