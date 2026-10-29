"""A wrong API token never holds up a page (review 2026-10-28, C9).

Every wrong Bearer token costs a bcrypt. The check ran on the request worker
threads that every page needs too (all routes are plain defs since F9), so one
address sending a burst of wrong tokens, inside the API's rate limit, held up
every signed-in user's page: 0.05 s alone, 8.8 s during the burst, on 2 CPUs.
Token checks now run on two threads of their own.
"""

import inspect
import threading
import time
from types import SimpleNamespace

import anyio
import pytest
from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request

from seqsetup.api import deps
from seqsetup.rate_limit import reset_all_limiters

CHECK_SECONDS = 0.2


class _SlowWrongTokens:
    """A token store whose check takes a while and never matches, as a bcrypt
    of a wrong token does. Counts how many checks run at once."""

    def __init__(self):
        self._lock = threading.Lock()
        self._running = 0
        self.most_at_once = 0

    def verify_token(self, plaintext):
        with self._lock:
            self._running += 1
            self.most_at_once = max(self.most_at_once, self._running)
        time.sleep(CHECK_SECONDS)
        with self._lock:
            self._running -= 1
        return None


def _request():
    return Request({"type": "http", "method": "GET", "path": "/api/runs", "query_string": b"",
                    "headers": [(b"authorization", b"Bearer not-a-real-token")],
                    "client": ("10.9.8.7", 5000)})


async def _as_fastapi_calls_it(dependency):
    if inspect.iscoroutinefunction(dependency):
        return await dependency(_request())
    return await run_in_threadpool(dependency, _request())


def _burst(page_workers: int, wrong_tokens: int):
    """Wrong tokens arrive at once on a server with ``page_workers`` request
    workers; a page asks for a worker a moment later. Returns how long the
    page waited for one, and the store."""
    reset_all_limiters()
    tokens = _SlowWrongTokens()
    dependency = deps.make_bearer_auth(SimpleNamespace(api_token_repo=tokens))
    waited = []

    async def main():
        anyio.to_thread.current_default_thread_limiter().total_tokens = page_workers

        async def wrong():
            with pytest.raises(HTTPException) as refused:
                await _as_fastapi_calls_it(dependency)
            assert refused.value.status_code == 401

        async def page():
            await anyio.sleep(0.05)
            started = time.perf_counter()
            await anyio.to_thread.run_sync(lambda: None)
            waited.append(time.perf_counter() - started)

        async with anyio.create_task_group() as group:
            for _ in range(wrong_tokens):
                group.start_soon(wrong)
            group.start_soon(page)

    anyio.run(main)
    return waited[0], tokens


class TestWrongTokensKeepOffThePageWorkers:

    def test_a_page_gets_a_worker_during_a_burst_of_wrong_tokens(self):
        waited, _tokens = _burst(page_workers=4, wrong_tokens=8)

        assert waited < CHECK_SECONDS / 2, f"the page waited {waited:.2f} s for a worker"

    def test_at_most_two_token_checks_run_at_once(self):
        _waited, tokens = _burst(page_workers=40, wrong_tokens=8)

        assert tokens.most_at_once <= 2, tokens.most_at_once

    def test_a_wrong_token_is_still_refused_401(self):
        reset_all_limiters()
        dependency = deps.make_bearer_auth(SimpleNamespace(api_token_repo=_SlowWrongTokens()))

        async def main():
            with pytest.raises(HTTPException) as refused:
                await _as_fastapi_calls_it(dependency)
            return refused.value

        refused = anyio.run(main)
        assert refused.status_code == 401
        assert refused.headers["WWW-Authenticate"] == 'Bearer realm="seqsetup"'

    def test_a_wrong_token_is_still_audited_with_its_address(self, monkeypatch):
        """The check moved onto its own threads; the audit row moved with it."""
        reset_all_limiters()
        audited = []
        monkeypatch.setattr(deps, "audit", lambda event, **kw: audited.append((event, kw)))
        dependency = deps.make_bearer_auth(SimpleNamespace(api_token_repo=_SlowWrongTokens()))

        async def main():
            with pytest.raises(HTTPException):
                await _as_fastapi_calls_it(dependency)

        anyio.run(main)
        assert [(event, kw.get("ip")) for event, kw in audited] == [("api.auth.failure", "10.9.8.7")]
