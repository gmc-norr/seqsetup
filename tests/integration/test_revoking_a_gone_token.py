"""Revoking a token that is already gone says so (review 2026-10-28, ui-pages).

Two admins revoking one token, or a Revoke on a page loaded before, answered
"Token 'Unknown' revoked" and wrote a second successful revoke to the audit
trail, of nothing. The second Revoke now says the token was already gone and
writes no audit row.
"""

import html

H = {"Origin": "http://testserver", "HX-Request": "true"}


class TestASecondRevoke:
    """The same token revoked twice."""

    def test_the_second_answer_says_it_was_already_gone(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        logged_in_client.post("/admin/api-tokens/create", data={"name": "LIMS"}, headers=H)
        token = ctx.api_token_repo.list_all()[0]
        first = logged_in_client.delete(f"/admin/api-tokens/{token.id}", headers=H)
        again = logged_in_client.delete(f"/admin/api-tokens/{token.id}", headers=H)
        assert "Token 'LIMS' revoked" in html.unescape(first.text)
        assert "revoked" not in html.unescape(again.text).replace("already revoked", "")
        assert "That token was already revoked; nothing was changed." in html.unescape(again.text)

    def test_only_the_first_is_audited(self, logged_in_client, fresh_app):
        _app, ctx, db = fresh_app
        logged_in_client.post("/admin/api-tokens/create", data={"name": "LIMS"}, headers=H)
        token = ctx.api_token_repo.list_all()[0]
        logged_in_client.delete(f"/admin/api-tokens/{token.id}", headers=H)
        logged_in_client.delete(f"/admin/api-tokens/{token.id}", headers=H)
        rows = list(db["audit_events"].find({"event": "api_token.revoked"}))
        assert [(row["outcome"], row["details"]["token_name"]) for row in rows] == [("success", "LIMS")]
