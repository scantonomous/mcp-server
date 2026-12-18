"""Tests for the server's refresh of the local security mailbox cache."""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import httpx
import keyring.errors
import pytest

from scantonomous_mcp import mailbox_cache, mailbox_refresh
from scantonomous_mcp.auth import AuthError
from scantonomous_mcp.client import ApiError, ScantonomousClient
from scantonomous_mcp.mailbox_cache import Cache, CachedItem

NOW = 1_800_000_000.0
DAY = 86_400.0
STAGE = "dev"
REPOSITORY = "github.com/acme/web"
ETAG = '"0123456789abcdef-7"'


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat().replace("+00:00", "Z")


def _finding_id(number: int) -> str:
    return f"fnd_{number:024x}"


def _item(number: int, *, severity: str = "high") -> CachedItem:
    return CachedItem(
        id=_finding_id(number),
        repository=REPOSITORY,
        severity=severity,
        created_at=_iso(NOW - 60),
    )


def _wire(item: CachedItem) -> dict[str, str]:
    return {
        "id": item.id,
        "kind": "dependency",
        "repository": item.repository,
        "severity": item.severity,
        "created_at": item.created_at,
    }


class FakeApi:
    """Stand-in for :class:`ScantonomousClient` that answers ``get_conditional`` from a script."""

    def __init__(self, *answers: tuple[int, str | None, Any] | BaseException) -> None:
        self._answers = list(answers)
        self.calls: list[tuple[str, str | None]] = []

    def get_conditional(self, path: str, etag: str | None) -> tuple[int, str | None, Any]:
        self.calls.append((path, etag))
        answer = self._answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _api(fake: FakeApi) -> ScantonomousClient:
    return cast(ScantonomousClient, fake)


def _cache_file() -> Path:
    return mailbox_cache.mailbox_dir(STAGE) / "cache.json"


def _write_cache(
    *, fetched_at: float, items: tuple[CachedItem, ...], etag: str | None = ETAG
) -> None:
    mailbox_cache.write_cache(STAGE, Cache(etag=etag, fetched_at=fetched_at, items=items))


@pytest.fixture(autouse=True)
def mailbox_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("SCANTONOMOUS_MAILBOX_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture(autouse=True)
def _no_pause_between_tests() -> None:
    mailbox_refresh._last_failure.clear()


def test_constants() -> None:
    assert mailbox_refresh.REFRESH_SECONDS == 900
    assert mailbox_refresh.HOOK_RECENT_SECONDS == 3600
    assert mailbox_refresh.TICK_SECONDS == 60


def test_idle_machine_does_not_ask() -> None:
    api = FakeApi()

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "idle"

    mailbox_cache.mark_hook_run(STAGE, now=NOW - 3601)
    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "idle"

    assert api.calls == []
    assert not _cache_file().exists()


def test_fresh_cache_is_not_asked_again() -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    _write_cache(fetched_at=NOW - 600, items=(_item(1),))
    api = FakeApi((304, ETAG, None))

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "fresh"
    assert api.calls == []

    _write_cache(fetched_at=NOW - 960, items=(_item(1),))
    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "not_modified"
    assert api.calls == [("/mailbox", ETAG)]


@pytest.mark.parametrize(
    "fetched_at",
    [NOW - mailbox_refresh.REFRESH_SECONDS, NOW + 60],
    ids=["exactly-refresh-seconds-old", "in-the-future"],
)
def test_cache_at_the_edges_is_not_fresh(fetched_at: float) -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    _write_cache(fetched_at=fetched_at, items=(_item(1),))
    api = FakeApi((304, ETAG, None))

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "not_modified"
    assert api.calls == [("/mailbox", ETAG)]


def test_refresh_sends_no_validator_for_an_unsendable_etag() -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    _write_cache(fetched_at=NOW - 1000, items=(_item(1),), etag='W/"\u00e9"')
    api = FakeApi((200, ETAG, {"version": 8, "items": []}))

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "updated"

    assert api.calls == [("/mailbox", None)]


def test_304_keeps_items_and_moves_the_clock() -> None:
    items = (_item(1, severity="critical"), _item(2))
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    _write_cache(fetched_at=NOW - 1000, items=items)
    api = FakeApi((304, ETAG, None))

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "not_modified"

    assert api.calls == [("/mailbox", ETAG)]
    assert mailbox_cache.read_cache(STAGE) == Cache(etag=ETAG, fetched_at=NOW, items=items)


def test_200_writes_the_new_items_and_etag() -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    kept = (_item(3, severity="critical"), _item(4))
    body = {
        "version": 8,
        "items": [
            _wire(kept[0]),
            "not an object",
            {"id": _finding_id(5), "repository": REPOSITORY, "severity": "high"},
            {**_wire(_item(6)), "created_at": 1_800_000_000},
            _wire(kept[1]),
        ],
    }
    api = FakeApi((200, '"0123456789abcdef-8"', body))

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "updated"

    assert api.calls == [("/mailbox", None)]
    assert mailbox_cache.read_cache(STAGE) == Cache(
        etag='"0123456789abcdef-8"', fetched_at=NOW, items=kept
    )


def test_200_replaces_an_old_cache() -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    _write_cache(fetched_at=NOW - 1000, items=(_item(1),))
    api = FakeApi((200, '"0123456789abcdef-8"', {"version": 8, "items": []}))

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "updated"

    assert api.calls == [("/mailbox", ETAG)]
    assert mailbox_cache.read_cache(STAGE) == Cache(
        etag='"0123456789abcdef-8"', fetched_at=NOW, items=()
    )


@pytest.mark.parametrize(
    "error",
    [
        AuthError("Not authenticated"),
        ApiError(503, "unavailable"),
        httpx.ConnectError("connection refused"),
        keyring.errors.KeyringLocked("locked"),
    ],
    ids=["auth", "api", "connect", "keyring"],
)
def test_failure_keeps_the_cache(error: BaseException) -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    _write_cache(fetched_at=NOW - 1000, items=(_item(1),))
    before = _cache_file().read_bytes()
    api = FakeApi(error)

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "failed"
    assert _cache_file().read_bytes() == before

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW + 300) == "failed"
    assert len(api.calls) == 1
    assert _cache_file().read_bytes() == before


def test_pause_ends_after_refresh_seconds() -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    api = FakeApi(httpx.ConnectError("down"), (200, ETAG, {"version": 1, "items": []}))

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "failed"
    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW + 899) == "failed"
    assert len(api.calls) == 1

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW + 900) == "updated"
    assert len(api.calls) == 2


def test_pause_is_per_stage() -> None:
    mailbox_cache.mark_hook_run("dev", now=NOW)
    mailbox_cache.mark_hook_run("beta", now=NOW)
    api = FakeApi(httpx.ConnectError("down"), (200, ETAG, {"version": 1, "items": []}))

    assert mailbox_refresh.refresh_once(_api(api), "dev", now=NOW) == "failed"
    assert mailbox_refresh.refresh_once(_api(api), "beta", now=NOW + 1) == "updated"


def test_success_clears_the_pause() -> None:
    # A success can only follow a failure within REFRESH_SECONDS when the clock moved
    # back in between; the later call must then not be held by the earlier failure.
    mailbox_cache.mark_hook_run(STAGE, now=NOW - 1000)
    api = FakeApi(
        httpx.ConnectError("down"),
        (200, ETAG, {"version": 1, "items": []}),
        (200, ETAG, {"version": 2, "items": []}),
    )

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "failed"
    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW - 1000) == "updated"
    _cache_file().unlink()

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW + 100) == "updated"
    assert len(api.calls) == 3


@pytest.mark.parametrize(
    "answer",
    [
        (200, ETAG, ["not", "an", "object"]),
        (200, ETAG, {"version": 1, "items": {"id": "x"}}),
        (200, ETAG, {"version": 1}),
        (202, ETAG, {"version": 1, "items": []}),
        ValueError("body is not JSON"),
    ],
    ids=["list-body", "items-not-list", "no-items", "status-202", "bad-json"],
)
def test_unexpected_answer_fails_and_keeps_the_cache(
    answer: tuple[int, str | None, Any] | BaseException,
) -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    _write_cache(fetched_at=NOW - 1000, items=(_item(1),))
    before = _cache_file().read_bytes()
    api = FakeApi(answer)

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "failed"
    assert _cache_file().read_bytes() == before


def test_304_without_a_cache_fails() -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    api = FakeApi((304, None, None))

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "failed"
    assert not _cache_file().exists()


def test_unwritable_cache_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    api = FakeApi((200, ETAG, {"version": 1, "items": []}))

    def refuse(stage: str, cache: Cache) -> None:
        raise PermissionError("read-only")

    monkeypatch.setattr(mailbox_refresh.mailbox_cache, "write_cache", refuse)

    assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "failed"


def test_unknown_stage_fails_without_asking() -> None:
    api = FakeApi()

    assert mailbox_refresh.refresh_once(_api(api), "staging", now=NOW) == "failed"
    assert api.calls == []


def test_failure_log_names_the_error_but_no_secret(caplog: pytest.LogCaptureFixture) -> None:
    mailbox_cache.mark_hook_run(STAGE, now=NOW)
    api = FakeApi(ApiError(429, "secret-detail-from-the-body", payload={"token": "tok-123"}))

    with caplog.at_level("DEBUG", logger="scantonomous_mcp.mailbox_refresh"):
        assert mailbox_refresh.refresh_once(_api(api), STAGE, now=NOW) == "failed"

    records = [r for r in caplog.records if r.name == "scantonomous_mcp.mailbox_refresh"]
    assert [r.levelname for r in records] == ["DEBUG"]
    text = caplog.text
    assert "ApiError" in text
    assert "429" in text
    assert "secret-detail-from-the-body" not in text
    assert "tok-123" not in text


class _StopLoop(Exception):
    """Raised by the stand-in sleep to end the loop under test."""


def _stop_after(ticks: int, slept: list[float]) -> Callable[[float], Any]:
    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        if len(slept) >= ticks:
            raise _StopLoop

    return fake_sleep


def test_loop_refreshes_at_start_and_every_tick(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, str, float]] = []
    slept: list[float] = []

    def fake_refresh_once(api: ScantonomousClient, stage: str, *, now: float) -> str:
        calls.append((api, stage, now))
        return "idle"

    monkeypatch.setattr(mailbox_refresh, "refresh_once", fake_refresh_once)
    monkeypatch.setattr(mailbox_refresh.asyncio, "sleep", _stop_after(3, slept))
    api = _api(FakeApi())

    before = time.time()
    with pytest.raises(_StopLoop):
        asyncio.run(mailbox_refresh.refresh_loop(api, STAGE))
    after = time.time()

    assert len(calls) == 3
    assert all(call[0] is api and call[1] == STAGE for call in calls)
    assert all(before <= call[2] <= after for call in calls)
    assert slept == [mailbox_refresh.TICK_SECONDS] * 3


def test_loop_deletes_old_markers_at_start(monkeypatch: pytest.MonkeyPatch) -> None:
    told = mailbox_cache.mailbox_dir(STAGE) / "told"
    told.mkdir(parents=True)
    old = told / f"session-{_finding_id(1)}-1"
    recent = told / f"session-{_finding_id(2)}-2"
    old.touch()
    recent.touch()
    real_now = time.time()
    os.utime(old, (real_now - 31 * DAY, real_now - 31 * DAY))
    os.utime(recent, (real_now - 29 * DAY, real_now - 29 * DAY))
    monkeypatch.setattr(mailbox_refresh.asyncio, "sleep", _stop_after(1, []))

    with pytest.raises(_StopLoop):
        asyncio.run(mailbox_refresh.refresh_loop(_api(FakeApi()), STAGE))

    assert not old.exists()
    assert recent.exists()


def test_loop_starts_without_a_markers_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr(mailbox_refresh.asyncio, "sleep", _stop_after(1, slept))

    with pytest.raises(_StopLoop):
        asyncio.run(mailbox_refresh.refresh_loop(_api(FakeApi()), STAGE))

    assert slept == [mailbox_refresh.TICK_SECONDS]


def _age(path: Path, days: float) -> None:
    then = time.time() - days * DAY
    os.utime(path, (then, then))


def test_cleanup_keeps_an_old_file_that_is_not_a_marker() -> None:
    told = mailbox_cache.mailbox_dir(STAGE) / "told"
    told.mkdir(parents=True)
    notes = told / "notes.txt"
    marker = told / f"s1-{_finding_id(1)}-20261101000000"
    notes.write_text("keep me", encoding="utf-8")
    marker.touch()
    _age(notes, 40)
    _age(marker, 40)

    mailbox_refresh._delete_old_markers(STAGE)

    assert not marker.exists()
    assert notes.exists()


def test_cleanup_through_a_linked_directory_keeps_other_files(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    notes = elsewhere / "notes.txt"
    notes.write_text("keep me", encoding="utf-8")
    _age(notes, 40)
    told = mailbox_cache.mailbox_dir(STAGE) / "told"
    told.parent.mkdir(parents=True)
    try:
        told.symlink_to(elsewhere, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("a symbolic link cannot be made here")

    mailbox_refresh._delete_old_markers(STAGE)

    assert notes.exists()
