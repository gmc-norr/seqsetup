"""A directory (LDAP or Active Directory) login lasts only while directory
sign-in is on. Switching sign-in to Local -- on Admin > Authentication, or with
the break-glass `pixi run use-local-sign-in` -- once left every open directory
login working, admin role included, until it timed out (30 min idle, 8 h at
most; review 2026-10-28, D13). Local logins are not touched by the switch.
"""

from starlette.testclient import TestClient

from seqsetup.models.auth_config import AuthConfig, AuthMethod, LDAPConfig
from seqsetup.models.user import User, UserRole

ORIGIN = {"Origin": "http://testserver"}


def _directory_sign_in(ctx, monkeypatch, method=AuthMethod.LDAP):
    ctx.auth_config_repo.save(AuthConfig(
        auth_method=method, allow_local_fallback=True,
        ldap_config=LDAPConfig(server_url="ldaps://dir.example", base_dn="dc=example,dc=org",
                               user_dn_pattern="uid={username},ou=people,dc=example,dc=org",
                               admin_group_dn="cn=admins,dc=example,dc=org",
                               user_group_dn="cn=users,dc=example,dc=org")))
    from seqsetup.services import ldap as ldap_mod
    monkeypatch.setattr(ldap_mod.LDAPService, "authenticate",
                        lambda self, u, p: User(username=u, display_name=u, role=UserRole.ADMIN,
                                                source="ldap"))


def _directory_admin(app):
    client = TestClient(app, base_url="http://testserver")
    r = client.post("/login/submit", data={"username": "diradmin", "password": "pw-from-dir"},
                    headers=ORIGIN, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert client.get("/admin/users", follow_redirects=False).status_code == 200
    return client


class TestADirectoryLoginEndsWhenSignInGoesLocal:

    def test_the_break_glass_command_ends_it(self, fresh_app, monkeypatch):
        app, ctx, db = fresh_app
        _directory_sign_in(ctx, monkeypatch)
        directory = _directory_admin(app)

        from seqsetup import use_local_sign_in
        assert use_local_sign_in.main(get_db=lambda: db, say=lambda *_: None) == 0

        assert directory.get("/admin/users", follow_redirects=False).status_code == 303

    def test_the_authentication_page_ends_it(self, fresh_app, logged_in_client, monkeypatch):
        app, ctx, _db = fresh_app
        _directory_sign_in(ctx, monkeypatch)
        directory = _directory_admin(app)

        r = logged_in_client.post("/admin/settings/auth-method",
                                  data={"auth_method": "local"}, headers=ORIGIN)
        assert r.status_code == 200
        assert ctx.auth_config_repo.get().auth_method is AuthMethod.LOCAL

        assert directory.get("/admin/users", follow_redirects=False).status_code == 303
        assert logged_in_client.get("/admin/users", follow_redirects=False).status_code == 200

    def test_the_login_page_asks_for_a_sign_in_again(self, fresh_app, monkeypatch):
        """The login page sends a live login on to /; an ended directory login
        gets the form, as any other ended login does."""
        app, ctx, db = fresh_app
        _directory_sign_in(ctx, monkeypatch)
        directory = _directory_admin(app)

        from seqsetup import use_local_sign_in
        assert use_local_sign_in.main(get_db=lambda: db, say=lambda *_: None) == 0

        r = directory.get("/login", follow_redirects=False)
        assert r.status_code == 200, r.headers.get("location")
        assert 'name="password"' in r.text


class TestADirectoryLoginLastsWhileDirectorySignInIsOn:

    def test_a_move_between_ldap_and_active_directory_keeps_it(self, fresh_app, logged_in_client,
                                                               monkeypatch):
        app, ctx, _db = fresh_app
        _directory_sign_in(ctx, monkeypatch)
        directory = _directory_admin(app)

        r = logged_in_client.post("/admin/settings/auth-method",
                                  data={"auth_method": "active_directory"}, headers=ORIGIN)
        assert r.status_code == 200
        assert ctx.auth_config_repo.get().auth_method is AuthMethod.ACTIVE_DIRECTORY

        assert directory.get("/admin/users", follow_redirects=False).status_code == 200

    def test_it_ends_for_good_when_directory_sign_in_comes_back(self, fresh_app, monkeypatch):
        app, ctx, db = fresh_app
        _directory_sign_in(ctx, monkeypatch)
        directory = _directory_admin(app)

        from seqsetup import use_local_sign_in
        assert use_local_sign_in.main(get_db=lambda: db, say=lambda *_: None) == 0
        assert directory.get("/admin/users", follow_redirects=False).status_code == 303
        _directory_sign_in(ctx, monkeypatch)

        assert directory.get("/admin/users", follow_redirects=False).status_code == 303
