# ABOUTME: Tests StreamManager._run_coroutine_threadsafe when no loop is running.
# ABOUTME: The rejected coroutine must be closed, not leaked as "never awaited".
import gc
import warnings
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def manager():
    from services.stream_manager import StreamManager

    with (
        patch("services.stream_manager.DatabaseManager") as db_mgr_cls,
        patch("services.stream_manager.SessionManager") as session_mgr_cls,
    ):
        db_mgr_cls.return_value = MagicMock()
        session_mgr_cls.return_value = MagicMock()
        return StreamManager(app_context_factory=MagicMock())


async def _work():
    return True


def test_no_loop_raises_and_closes_coroutine(manager):
    assert manager._loop is None
    coro = _work()

    with pytest.raises(RuntimeError, match="not running"):
        manager._run_coroutine_threadsafe(coro)

    # A closed coroutine has no frame; a leaked one still does.
    assert coro.cr_frame is None


def test_refresh_without_loop_emits_no_runtime_warning(manager):
    # Unawaited-coroutine warnings fire from a finalizer when the object
    # is collected, where an "error" filter is swallowed — so record them.
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert manager.refresh_stream_tak_workers(1) is False
        gc.collect()

    never_awaited = [
        str(w.message) for w in caught if "never awaited" in str(w.message)
    ]
    assert never_awaited == []
