"""The sync scheduler stops as soon as it is asked, and still checks again
after its wait.

It used to sleep in one-second steps, so stop() waited up to a second; every
integration test stops the app's scheduler, and that wait was most of each
test's setup (2026-10-28: the server suite took 359 s, 120 s without it).
"""

import threading
import time
from types import SimpleNamespace

from seqsetup.services.scheduler import ProfileSyncScheduler


class _Config:
    """A config repository whose sync is switched off; counts the checks."""

    def __init__(self):
        self.checks = 0
        self._lock = threading.Lock()

    def get(self):
        with self._lock:
            self.checks += 1
        return SimpleNamespace(sync_enabled=False, github_repo_url="")


def _wait_for(condition, seconds=5.0):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "the scheduler never got there"
        time.sleep(0.01)


class TestTheSchedulerStopsPromptly:
    """stop() returns at once, also while the loop waits for its next check."""

    def test_stop_during_the_wait_returns_at_once(self):
        config = _Config()
        scheduler = ProfileSyncScheduler(sync_service=None, config_repo=config)
        scheduler.start()
        _wait_for(lambda: config.checks >= 1)
        time.sleep(0.1)  # into the wait before the next check

        started = time.perf_counter()
        scheduler.stop()
        took = time.perf_counter() - started

        assert took < 0.5, f"stop() took {took:.2f} s"
        assert scheduler.is_running is False

    def test_the_loop_checks_again_after_its_interval(self):
        config = _Config()
        scheduler = ProfileSyncScheduler(sync_service=None, config_repo=config)
        scheduler._check_interval = 0.05
        scheduler.start()
        try:
            _wait_for(lambda: config.checks >= 3)
        finally:
            scheduler.stop()

    def test_a_restart_waits_its_interval_again(self):
        config = _Config()
        scheduler = ProfileSyncScheduler(sync_service=None, config_repo=config)
        scheduler.start()
        _wait_for(lambda: config.checks >= 1)
        scheduler.stop()

        scheduler.start()
        try:
            _wait_for(lambda: config.checks >= 2)
            time.sleep(0.2)
            assert config.checks == 2, "a restarted scheduler checked without waiting"
        finally:
            scheduler.stop()
