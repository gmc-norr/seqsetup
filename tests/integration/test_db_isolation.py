"""Each application context is bound to this test's isolated database."""

import pytest


class TestEachTestGetsItsOwnDatabase:
    """The app's repos use this test's database, not an earlier test's."""

    @pytest.mark.parametrize("attempt", [1, 2])
    def test_repos_use_this_tests_database(self, fresh_app, attempt):
        app, ctx, db = fresh_app
        assert app.state.ctx is ctx
        assert ctx.run_repo.collection.database is db
