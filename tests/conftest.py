"""Pytest configuration with pure coroutine stepper (zero socket pair usage for Windows sandbox compatibility)."""

from __future__ import annotations

import inspect
import pytest


def run_coroutine_sync(coro):
    """Drive an async coroutine to completion without creating an OS loopback socket pair."""
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("Coroutine yielded a non-completed future; use SyncSessionAdapter in tests.")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "asyncio: mark test as asynchronous")


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> bool | None:
    testfunction = pyfuncitem.obj
    if inspect.iscoroutinefunction(testfunction):
        funcargs = pyfuncitem.funcargs
        testargs = {arg: funcargs[arg] for arg in pyfuncitem._fixtureinfo.argnames}
        run_coroutine_sync(testfunction(**testargs))
        return True
    return None
