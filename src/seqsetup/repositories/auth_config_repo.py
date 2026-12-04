"""Repository for authentication configuration."""

from ..models.auth_config import AuthConfig
from .base import SingletonConfigRepository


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
        matches nothing."""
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
        return result.matched_count == 1
