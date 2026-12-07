"""A kit the config sync made belongs to no user (review 2026-10-28, security).

A synced kit's owner is written as "github_sync", which is also a valid
username, so a standard user of that name -- local or from the directory --
could delete every synced kit. Only an admin may delete a synced kit; a
standard user still deletes the kits they uploaded. The delete route and the
two pages that show a Delete button read one rule, IndexKit.deletable_by.
"""

from starlette.testclient import TestClient

from seqsetup.models.index import Index, IndexKit, IndexPair, IndexType
from seqsetup.models.local_user import LocalUser
from seqsetup.models.user import UserRole

ORIGIN = {"Origin": "http://testserver"}


def _kit(name, created_by, source):
    return IndexKit(name=name, version="1.0.0", created_by=created_by, source=source,
                    index_pairs=[IndexPair(id="p1", name="p1",
                                           index1=Index(name="i7", sequence="ACGTACGT",
                                                        index_type=IndexType.I7))])


def _client_as(app, ctx, username):
    user = LocalUser(username=username, display_name=username, role=UserRole.STANDARD)
    user.set_password("Strong-Op3r4tor!")
    ctx.local_user_repo.save(user)
    client = TestClient(app, base_url="http://testserver")
    assert client.post("/login/submit", data={"username": username, "password": "Strong-Op3r4tor!"},
                       headers=ORIGIN, follow_redirects=False).status_code == 303
    return client


class TestTheRule:
    """IndexKit.deletable_by, the one rule."""

    def test_an_admin_may_delete_any_kit(self):
        assert _kit("K", "github_sync", "github").deletable_by("anyone", is_admin=True)

    def test_a_standard_user_may_delete_a_kit_they_uploaded(self):
        assert _kit("K", "alice", "user").deletable_by("alice", is_admin=False)

    def test_a_standard_user_may_not_delete_another_users_kit(self):
        assert not _kit("K", "alice", "user").deletable_by("bob", is_admin=False)

    def test_a_standard_user_named_like_the_sync_may_not_delete_a_synced_kit(self):
        assert not _kit("K", "github_sync", "github").deletable_by("github_sync", is_admin=False)


class TestTheRoutesAndPages:
    """A standard user named github_sync, against a synced kit."""

    def test_the_delete_is_refused(self, fresh_app):
        app, ctx, _db = fresh_app
        ctx.index_kit_repo.save(_kit("SyncedKit", "github_sync", "github"))
        client = _client_as(app, ctx, "github_sync")
        assert client.delete("/indexes/kits/SyncedKit/1.0.0", headers=ORIGIN).status_code == 403
        assert ctx.index_kit_repo.get_by_name_and_version("SyncedKit", "1.0.0") is not None

    def test_no_page_offers_the_delete(self, fresh_app):
        app, ctx, _db = fresh_app
        ctx.index_kit_repo.save(_kit("SyncedKit", "github_sync", "github"))
        client = _client_as(app, ctx, "github_sync")
        for page in ("/indexes", "/indexes/kits/SyncedKit/1.0.0"):
            text = client.get(page).text
            assert 'hx-delete="/indexes/kits/SyncedKit/1.0.0"' not in text, page

    def test_a_kit_they_uploaded_is_still_theirs_to_delete(self, fresh_app):
        app, ctx, _db = fresh_app
        ctx.index_kit_repo.save(_kit("MyKit", "alice", "user"))
        client = _client_as(app, ctx, "alice")
        assert 'hx-delete="/indexes/kits/MyKit/1.0.0"' in client.get("/indexes").text
        assert client.delete("/indexes/kits/MyKit/1.0.0", headers=ORIGIN).status_code == 200
        assert ctx.index_kit_repo.get_by_name_and_version("MyKit", "1.0.0") is None
