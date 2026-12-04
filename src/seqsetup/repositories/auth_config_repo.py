"""Repository for authentication configuration."""

from ..models.auth_config import AuthConfig
from .base import SingletonConfigRepository

_COMPARE_AND_SET_TRIES = 5


class AuthConfigRepository(SingletonConfigRepository[AuthConfig]):
    """Repository for managing authentication configuration in MongoDB."""

    CONFIG_ID = "auth_config"
    MODEL_CLASS = AuthConfig

    def mark_ldap_tested(self, tested: AuthConfig) -> bool:
        """Set ldap_tested on the stored settings, only while they still hold
        the sign-in method and directory settings ``tested`` was read with.
        True when it was set.

        The stored settings are compared as they are read, so one the
        document leaves out is its default: the filter once asked for every
        field to be stored with the tested value, and a document without
        ``receive_timeout`` made a passed test say the settings had changed
        (outside review of 8d8afb8, finding 7). The write then names the
        stored settings just compared, whole, so a save landing in between
        matches nothing.

        A write that matched nothing says only that something was written in
        between, not what: a second test of the same settings setting the
        flag first made this one say they had changed (outside review of
        1ce4689, finding 4). So the settings are read and compared again, a
        few times; only settings that differ from the tested ones, or writes
        that keep landing, leave the test unrecorded."""
        for _ in range(_COMPARE_AND_SET_TRIES):
            doc = self.collection.find_one({"_id": self.CONFIG_ID})
            if not doc or "config" not in doc:
                return False
            stored = self.MODEL_CLASS.from_dict(doc["config"])
            if (stored.auth_method != tested.auth_method
                    or stored.ldap_config.to_dict() != tested.ldap_config.to_dict()):
                return False
            result = self.collection.update_one(
                {"_id": self.CONFIG_ID, "config": doc["config"]},
                {"$set": {"config.ldap_tested": True}})
            if result.matched_count == 1:
                return True
        return False
