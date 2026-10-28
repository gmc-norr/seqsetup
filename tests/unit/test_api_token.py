"""Tests for API token model."""

import pytest

from seqsetup.models.api_token import ApiToken


class TestApiTokenGeneration:
    """Tests for token generation and hashing."""

    def test_generate_token_returns_string(self):
        token = ApiToken.generate_token()
        assert isinstance(token, str)
        assert len(token) > 20

    def test_generate_token_unique(self):
        tokens = {ApiToken.generate_token() for _ in range(10)}
        assert len(tokens) == 10

    def test_hash_token_returns_bcrypt_hash_and_prefix(self):
        plaintext = ApiToken.generate_token()
        hashed, prefix = ApiToken.hash_token(plaintext)
        assert isinstance(hashed, str)
        assert hashed.startswith("$2")
        assert prefix == plaintext[:8]

    def test_hash_token_different_each_time(self):
        plaintext = "test-token"
        hash1, prefix1 = ApiToken.hash_token(plaintext)
        hash2, prefix2 = ApiToken.hash_token(plaintext)
        assert hash1 != hash2  # different salts
        assert prefix1 == prefix2  # same prefix


class TestApiTokenVerify:
    """Tests for token verification."""

    def test_verify_correct_token(self):
        plaintext = ApiToken.generate_token()
        hashed, prefix = ApiToken.hash_token(plaintext)
        token = ApiToken(
            name="test",
            token_hash=hashed,
            token_prefix=prefix,
        )
        assert token.verify(plaintext) is True

    def test_verify_wrong_token(self):
        plaintext = ApiToken.generate_token()
        hashed, prefix = ApiToken.hash_token(plaintext)
        token = ApiToken(
            name="test",
            token_hash=hashed,
            token_prefix=prefix,
        )
        assert token.verify("wrong-token") is False

    def test_verify_empty_token(self):
        plaintext = ApiToken.generate_token()
        hashed, prefix = ApiToken.hash_token(plaintext)
        token = ApiToken(
            name="test",
            token_hash=hashed,
            token_prefix=prefix,
        )
        assert token.verify("") is False


class TestApiTokenSerialization:
    """Tests for to_dict / from_dict round-trip."""

    def test_to_dict_has_expected_keys(self):
        token = ApiToken(name="my-token", token_hash="hash", token_prefix="abcd1234", created_by="admin")
        d = token.to_dict()
        assert d["_id"] == token.id
        assert d["name"] == "my-token"
        assert d["token_hash"] == "hash"
        assert d["token_prefix"] == "abcd1234"
        assert d["created_by"] == "admin"
        assert "created_at" in d

    def test_round_trip(self):
        original = ApiToken(name="round-trip", token_hash="hash123", token_prefix="prefix12", created_by="user1")
        d = original.to_dict()
        restored = ApiToken.from_dict(d)
        assert restored.id == original.id
        assert restored.name == original.name
        assert restored.token_hash == original.token_hash
        assert restored.token_prefix == original.token_prefix
        assert restored.created_by == original.created_by

    def test_from_dict_missing_fields(self):
        token = ApiToken.from_dict({})
        assert token.name == ""
        assert token.token_hash == ""
        assert token.token_prefix == ""
        assert token.created_by == ""

    def test_from_dict_uses_id_fallback(self):
        token = ApiToken.from_dict({"id": "abc123"})
        assert token.id == "abc123"

class TestApiTokenExpiry:
    """expires_at gates whether a token may authenticate; last_used_at tracks usage."""

    def test_is_expired_false_when_expires_at_none(self):
        from seqsetup.models.api_token import ApiToken
        token = ApiToken(expires_at=None)
        assert token.is_expired() is False

    def test_is_expired_false_when_in_future(self):
        from datetime import timedelta
        from seqsetup.models.api_token import ApiToken
        from seqsetup.utils.clock import utcnow
        token = ApiToken(expires_at=utcnow() + timedelta(hours=1))
        assert token.is_expired() is False

    def test_is_expired_true_when_past(self):
        from datetime import timedelta
        from seqsetup.models.api_token import ApiToken
        from seqsetup.utils.clock import utcnow
        token = ApiToken(expires_at=utcnow() - timedelta(hours=1))
        assert token.is_expired() is True

    def test_round_trip_preserves_expires_at_and_last_used_at(self):
        from datetime import datetime
        from seqsetup.models.api_token import ApiToken
        original = ApiToken(
            name="t",
            token_hash="h",
            expires_at=datetime(2030, 1, 1, 12, 0, 0),
            last_used_at=datetime(2026, 5, 1, 12, 0, 0),
        )
        restored = ApiToken.from_dict(original.to_dict())
        assert restored.expires_at == datetime(2030, 1, 1, 12, 0, 0)
        assert restored.last_used_at == datetime(2026, 5, 1, 12, 0, 0)

    def test_round_trip_handles_missing_expiry_fields(self):
        from seqsetup.models.api_token import ApiToken
        restored = ApiToken.from_dict({"name": "legacy", "token_hash": "h"})
        assert restored.expires_at is None
        assert restored.last_used_at is None


class TestApiTokenLookup:
    @pytest.mark.parametrize("has_prefix", [True, False])
    def test_only_current_tokens_can_authenticate(self, has_prefix):
        import mongomock
        from seqsetup.repositories.api_token_repo import ApiTokenRepository

        plaintext = ApiToken.generate_token()
        hashed, prefix = ApiToken.hash_token(plaintext)
        repo = ApiTokenRepository(mongomock.MongoClient()["tokens"])
        token = ApiToken(name="client", token_hash=hashed,
                         token_prefix=prefix if has_prefix else "")
        repo.save(token)

        authenticated = repo.verify_token(plaintext)

        if has_prefix:
            assert authenticated.id == token.id
            assert repo.get_by_id(token.id).last_used_at is not None
        else:
            assert authenticated is None
            assert repo.get_by_id(token.id).last_used_at is None
