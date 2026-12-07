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
    assert "settings were saved again while the test ran" in answer["r"].text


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


def test_a_stored_setting_left_out_is_its_default_not_a_change(
        logged_in_client, fresh_app, monkeypatch):
    """Stored settings that leave ``receive_timeout`` out are read with its
    default, 10. The flag's filter asked for the field to be stored as 10, so
    a passed test said the settings had changed and was not recorded (outside
    review of 8d8afb8, finding 7)."""
    _app, ctx, _db = fresh_app
    c = logged_in_client
    c.post("/admin/settings/auth-method", data={"auth_method": "ldap"}, headers=H)
    assert c.post("/admin/settings/ldap", data=LDAP_FORM, headers=H).status_code == 200
    changed = ctx.auth_config_repo.collection.update_one(
        {"_id": "auth_config"}, {"$unset": {"config.ldap_config.receive_timeout": ""}})
    assert changed.modified_count == 1
    assert ctx.auth_config_repo.get().ldap_config.receive_timeout == 10
    monkeypatch.setattr(ldap_module.LDAPService, "test_connection",
                        lambda self: (True, "Connected"))

    answer = c.post("/admin/settings/ldap/test", headers=H)

    assert "Connected" in answer.text, answer.text[:300]
    assert ctx.auth_config_repo.get().ldap_tested
    stored = ctx.auth_config_repo.collection.find_one({"_id": "auth_config"})["config"]
    assert "receive_timeout" not in stored["ldap_config"], "the test wrote more than its flag"


def test_the_flag_is_set_only_on_the_document_that_was_compared(fresh_app):
    """A save landing between the compare and the write still wins: the
    write names the stored settings it compared, whole."""
    _app, ctx, _db = fresh_app
    repo = ctx.auth_config_repo
    tested = repo.get()
    tested.ldap_config.server_url = "ldaps://dc.example.com"
    repo.save(tested)
    real_update = repo.collection.update_one

    def a_save_lands_first(match, change, *args, **kwargs):
        newer = repo.get()
        newer.ldap_config.admin_group_dn = "cn=seqsetup-admins,dc=example,dc=com"
        repo.save(newer)
        return real_update(match, change, *args, **kwargs)

    repo.collection.update_one = a_save_lands_first
    try:
        assert repo.mark_ldap_tested(tested) is False
    finally:
        del repo.collection.update_one
    assert not repo.get().ldap_tested
    assert repo.get().ldap_config.admin_group_dn == "cn=seqsetup-admins,dc=example,dc=com"


def _with_a_write_landing_first(repo, write, times=1):
    """Make ``write`` land between mark_ldap_tested's read and its own
    write, for the first ``times`` writes. Returns how many it tried."""
    real_update = repo.collection.update_one
    tried = []

    def lands_first(match, change, *args, **kwargs):
        tried.append(match)
        if len(tried) <= times:
            write(real_update)
        return real_update(match, change, *args, **kwargs)

    repo.collection.update_one = lands_first
    return tried


def _stored_ldap_settings(repo):
    tested = repo.get()
    tested.ldap_config.server_url = "ldaps://dc.example.com"
    repo.save(tested)
    assert not repo.get().ldap_tested
    return tested


def test_two_tests_at_once_are_both_recorded(fresh_app):
    """Both read the stored settings before either writes. The first sets
    the flag; the second's write named the settings whole, the flag as it
    was read included, so it matched nothing and a passed test of unchanged
    settings said they had changed (outside review of 1ce4689, finding 4)."""
    _app, ctx, _db = fresh_app
    repo = ctx.auth_config_repo
    tested = _stored_ldap_settings(repo)

    def the_other_test_records_first(update):
        assert update({"_id": "auth_config"},
                      {"$set": {"config.ldap_tested": True}}).modified_count == 1

    _with_a_write_landing_first(repo, the_other_test_records_first)
    try:
        assert repo.mark_ldap_tested(tested) is True
    finally:
        del repo.collection.update_one
    assert repo.get().ldap_tested
    assert repo.get().ldap_config.server_url == "ldaps://dc.example.com"


def test_a_save_of_something_the_test_did_not_test_is_no_change(fresh_app):
    """Only the sign-in method and the directory settings are what a test
    tested; a write of anything else meanwhile is kept, and the test is
    recorded."""
    _app, ctx, _db = fresh_app
    repo = ctx.auth_config_repo
    tested = _stored_ldap_settings(repo)
    assert repo.get().allow_local_fallback is True

    def local_fallback_is_switched_off(update):
        update({"_id": "auth_config"}, {"$set": {"config.allow_local_fallback": False}})

    _with_a_write_landing_first(repo, local_fallback_is_switched_off)
    try:
        assert repo.mark_ldap_tested(tested) is True
    finally:
        del repo.collection.update_one
    assert repo.get().ldap_tested
    assert repo.get().allow_local_fallback is False


def test_writes_that_never_stop_landing_end_the_wait(fresh_app):
    """Control: the read-compare-write is tried a few times, not for ever;
    then the test is not recorded and says to run it again."""
    _app, ctx, _db = fresh_app
    repo = ctx.auth_config_repo
    tested = _stored_ldap_settings(repo)
    flips = []

    def local_fallback_flips(update):
        flips.append(1)
        update({"_id": "auth_config"},
               {"$set": {"config.allow_local_fallback": len(flips) % 2 == 0}})

    tried = _with_a_write_landing_first(repo, local_fallback_flips, times=10**6)
    try:
        assert repo.mark_ldap_tested(tested) is False
    finally:
        del repo.collection.update_one
    assert 1 < len(tried) <= 10
    assert not repo.get().ldap_tested


def test_a_result_not_recorded_still_says_what_the_server_answered(
        logged_in_client, fresh_app, monkeypatch):
    """The flag could not be set -- the settings changed, or were saved over
    and over until the tries ran out -- and the page said only that the
    settings had changed, leaving out the server's own answer (outside
    review of 5e657ee, finding 5). It now says the result was not recorded
    because the settings were saved again, and what the server answered."""
    _app, ctx, _db = fresh_app
    c = logged_in_client
    c.post("/admin/settings/auth-method", data={"auth_method": "ldap"}, headers=H)
    assert c.post("/admin/settings/ldap", data=LDAP_FORM, headers=H).status_code == 200
    monkeypatch.setattr(ldap_module.LDAPService, "test_connection",
                        lambda self: (True, "Connected to dc.example.com"))
    monkeypatch.setattr(type(ctx.auth_config_repo), "mark_ldap_tested", lambda self, tested: False)
    answer = c.post("/admin/settings/ldap/test", headers=H)
    assert "Connected to dc.example.com" in answer.text
    assert "not recorded" in answer.text
    assert "saved again while the test ran" in answer.text
    assert not ctx.auth_config_repo.get().ldap_tested
