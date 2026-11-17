"""The Authentication page shows no empty red box (review 2026-10-28, ui-pages).

The sign-in test's result block sits inside the page's content block, so the
full page rendered it too, with no message: an empty red error box under the
form. It now renders only with a message; the test's own answer still shows.
"""

import re

H = {"Origin": "http://testserver", "HX-Request": "true"}


class TestTheResultBox:
    """The full page, and the sign-in test's own answer."""

    def test_the_full_page_has_no_empty_red_box(self, logged_in_client):
        page = logged_in_client.get("/admin/authentication").text
        assert not re.findall(r'<div class="bg-red-100[^"]*">\s*</div>', page)

    def test_a_refused_test_still_shows_its_message(self, logged_in_client):
        answer = logged_in_client.post("/admin/settings/ldap/test-auth",
                                       data={"test_username": "", "test_password": ""},
                                       headers=H)
        assert re.search(r'<div class="bg-red-100[^"]*">\s*\S', answer.text), answer.text[:300]
