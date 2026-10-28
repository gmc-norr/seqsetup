"""Repositories and services shared by one application instance."""

from pymongo.database import Database

from .repositories import IndexKitRepository, RunRepository
from .repositories.api_token_repo import ApiTokenRepository
from .repositories.application_profile_repo import ApplicationProfileRepository
from .repositories.auth_config_repo import AuthConfigRepository
from .repositories.instrument_config_repo import InstrumentConfigRepository
from .repositories.instrument_definition_repo import InstrumentDefinitionRepository
from .repositories.local_user_repo import LocalUserRepository
from .repositories.profile_sync_config_repo import ProfileSyncConfigRepository
from .repositories.sample_api_config_repo import SampleApiConfigRepository
from .repositories.test_profile_repo import TestProfileRepository
from .repositories.run_export_repo import RunExportRepository
from .repositories.run_template_repo import RunTemplateRepository
from .repositories.run_history_repo import RunHistoryRepository
from .repositories.deleted_run_repo import DeletedRunRepository
from .repositories.audit_event_repo import AuditEventRepository
from .repositories.web_session_repo import WebSessionRepository
from .repositories.edit_lock_repo import EditLockRepository

from .services.auth import AuthService
from .services.github_sync import GitHubSyncService


class AppContext:
    """Build the complete application context over one database."""

    def __init__(self, db: Database):
        self.run_repo = RunRepository(db)
        self.index_kit_repo = IndexKitRepository(db)
        self.run_export_repo = RunExportRepository(db)
        self.test_profile_repo = TestProfileRepository(db)
        self.app_profile_repo = ApplicationProfileRepository(db)
        self.instrument_config_repo = InstrumentConfigRepository(db)
        self.auth_config_repo = AuthConfigRepository(db)
        self.sample_api_config_repo = SampleApiConfigRepository(db)
        self.api_token_repo = ApiTokenRepository(db)
        self.local_user_repo = LocalUserRepository(db)
        self.instrument_definition_repo = InstrumentDefinitionRepository(db)
        self.profile_sync_config_repo = ProfileSyncConfigRepository(db)
        self.run_template_repo = RunTemplateRepository(db)
        self.run_history_repo = RunHistoryRepository(db)
        self.deleted_run_repo = DeletedRunRepository(db)
        self.audit_event_repo = AuditEventRepository(db)
        self.web_session_repo = WebSessionRepository(db)
        self.edit_lock_repo = EditLockRepository(db)
        self.github_sync_service = GitHubSyncService(
            self.profile_sync_config_repo, self.app_profile_repo, self.test_profile_repo,
            self.instrument_definition_repo, self.index_kit_repo,
        )
        self.auth_service = AuthService(lambda: self.auth_config, lambda: self.local_user_repo)

    @property
    def instrument_config(self):
        return self.instrument_config_repo.get()

    @property
    def auth_config(self):
        return self.auth_config_repo.get()

    @property
    def sample_api_config(self):
        return self.sample_api_config_repo.get()
