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
        True when it was set."""
        match = {"_id": self.CONFIG_ID, "config.auth_method": tested.auth_method.value}
        for key, value in tested.ldap_config.to_dict().items():
            match[f"config.ldap_config.{key}"] = value
        result = self.collection.update_one(match, {"$set": {"config.ldap_tested": True}})
        return result.matched_count == 1
