"""A connection test never writes over settings saved while it ran (review
2026-10-28, ui-pages).

"Run Connection Test" loaded the whole sign-in settings, waited for the
directory server (up to the connect timeout, 10 s by default), then saved
everything it had loaded with ldap_tested on. An Admins group narrowed and
saved on the same page meanwhile was written back to the old, wider one. The
test now only marks the settings tested, and only while they are the ones it
tested; otherwise it says the result was not recorded.
"""

import threading

from seqsetup.services import ldap as ldap_module

H = {"Origin": "http://testserver", "HX-Request": "true"}
LDAP_FORM = {
    "server_url": "ldaps://dc.example.com", "base_dn": "dc=example,dc=com",
    "user_dn_pattern": "uid={username},ou=people,dc=example,dc=com",
    "user_group_dn": "cn=users,dc=example,dc=com",
    "admin_group_dn": "cn=everyone,dc=example,dc=com",
    "use_ssl": "on", "verify_ssl_cert": "on",
}


def test_a_setting_saved_during_a_connection_test_is_kept(logged_in_client, fresh_app, monkeypatch):
    _app, ctx, _db = fresh_app
    c = logged_in_client
    c.post("/admin/settings/auth-method", data={"auth_method": "ldap"}, headers=H)
    assert c.post("/admin/settings/ldap", data=LDAP_FORM, headers=H).status_code == 200

    started, release = threading.Event(), threading.Event()

    def slow_test_connection(self):
        started.set()
        release.wait(10)        # the server is slow to answer
        return True, "Connected"

    monkeypatch.setattr(ldap_module.LDAPService, "test_connection", slow_test_connection)
    answer = {}
    t = threading.Thread(target=lambda: answer.setdefault(
        "r", c.post("/admin/settings/ldap/test", headers=H)))
    t.start()
    assert started.wait(10)
    # Meanwhile the admin narrows the Admins group and saves.
    fixed = dict(LDAP_FORM, admin_group_dn="cn=seqsetup-admins,dc=example,dc=com")
    saved = c.post("/admin/settings/ldap", data=fixed, headers=H)
    assert "LDAP configuration saved" in saved.text
    release.set()
    t.join(15)
    stored = ctx.auth_config_repo.get().ldap_config.admin_group_dn
    assert stored == "cn=seqsetup-admins,dc=example,dc=com"
    assert not ctx.auth_config_repo.get().ldap_tested
    assert "settings were changed while the test ran" in answer["r"].text


def test_a_test_with_nothing_saved_meanwhile_is_recorded(logged_in_client, fresh_app, monkeypatch):
    _app, ctx, _db = fresh_app
    c = logged_in_client
    c.post("/admin/settings/auth-method", data={"auth_method": "ldap"}, headers=H)
    assert c.post("/admin/settings/ldap", data=LDAP_FORM, headers=H).status_code == 200
    monkeypatch.setattr(ldap_module.LDAPService, "test_connection",
                        lambda self: (True, "Connected"))
    answer = c.post("/admin/settings/ldap/test", headers=H)
    assert "Connected" in answer.text
    assert ctx.auth_config_repo.get().ldap_tested
    assert ctx.auth_config_repo.get().ldap_config.admin_group_dn == LDAP_FORM["admin_group_dn"]
