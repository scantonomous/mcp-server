"""Keep the local security mailbox cache fresh while the server runs.

The ``mailbox-hook`` subcommand only reads ``~/.scantonomous/mailbox/{stage}/cache.json``;
this module is what writes it. While prompts are arriving (the hook recorded a run within
:data:`HOOK_RECENT_SECONDS`), a running server asks ``GET /mailbox`` with the cached ETag at
most once every :data:`REFRESH_SECONDS`. The file's ``fetched_at`` is the clock, so several
server processes on one machine together ask about once in that time.

One known limit: if an acknowledgement drops an item from the cache while a refresh's
request is still on its way, that refresh's write can put the item back. The next
refresh corrects it.
"""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import Any, Final

import httpx
import keyring.errors

from . import mailbox_cache
from .auth import AuthError
from .client import ApiError, ScantonomousClient
from .mailbox_cache import Cache, CachedItem

logger = logging.getLogger(__name__)

REFRESH_SECONDS: Final[int] = 900
HOOK_RECENT_SECONDS: Final[int] = 3600
TICK_SECONDS: Final[int] = 60

_MAILBOX_PATH: Final[str] = "/mailbox"
_TOLD_DIR: Final[str] = "told"
_SECONDS_PER_DAY: Final[int] = 86_400
_ITEM_FIELDS: Final[tuple[str, ...]] = ("id", "repository", "severity", "created_at")

#: The ``now`` of the last failed refresh, per stage. Cleared by a success.
_last_failure: dict[str, float] = {}


def refresh_once(api: ScantonomousClient, stage: str, *, now: float) -> str:
    """Refresh a stage's mailbox cache if prompts are arriving and the cache is stale.

    The checks run in this order, and the first two touch no credential and no network:

    - ``idle``: the hook recorded no run within :data:`HOOK_RECENT_SECONDS`.
    - ``fresh``: the cache was fetched less than :data:`REFRESH_SECONDS` before *now*.
    - ``failed`` without a request: this process failed less than :data:`REFRESH_SECONDS`
      before *now*.

    Otherwise it asks ``/mailbox`` with the cached ETag. A 304 rewrites the cache with
    ``fetched_at`` set to *now* (``not_modified``); a 200 writes the new items and ETag
    (``updated``). An :class:`AuthError`, :class:`ApiError`, :class:`httpx.HTTPError`,
    :class:`keyring.errors.KeyringError` (a locked or unreachable keychain),
    :class:`OSError` or :class:`ValueError` answers ``failed``, leaves the cache as it was
    and starts the pause.

    :param api: The authenticated API client.
    :param stage: The server's stage.
    :param now: The current time, in epoch seconds; the only clock this function reads.
    :returns: ``idle``, ``fresh``, ``not_modified``, ``updated`` or ``failed``.
    :rtype: str
    """
    try:
        if not mailbox_cache.hook_ran_within(stage, HOOK_RECENT_SECONDS, now=now):
            return "idle"
        cache = mailbox_cache.read_cache(stage)
        if cache is not None and 0 <= now - cache.fetched_at < REFRESH_SECONDS:
            return "fresh"
        last_failure = _last_failure.get(stage)
        if last_failure is not None and 0 <= now - last_failure < REFRESH_SECONDS:
            return "failed"
        outcome = _fetch(api, stage, cache, now=now)
    except (
        AuthError,
        ApiError,
        httpx.HTTPError,
        keyring.errors.KeyringError,
        OSError,
        ValueError,
    ) as e:
        _last_failure[stage] = now
        status = f" (status {e.status_code})" if isinstance(e, ApiError) else ""
        logger.debug("Mailbox refresh failed: %s%s", type(e).__name__, status)
        return "failed"
    _last_failure.pop(stage, None)
    return outcome


async def refresh_loop(api: ScantonomousClient, stage: str) -> None:
    """Delete old ``told/`` markers, then run :func:`refresh_once` every tick, forever.

    :func:`refresh_once` runs in a worker thread, so the event loop keeps serving tool
    calls while it waits on the network. Nothing is caught here beyond what
    :func:`refresh_once` already turns into ``failed``.

    :param api: The authenticated API client.
    :param stage: One of :data:`mailbox_cache.STAGES`.
    """
    await asyncio.to_thread(_delete_old_markers, stage)
    while True:
        await asyncio.to_thread(refresh_once, api, stage, now=time.time())
        await asyncio.sleep(TICK_SECONDS)


def _fetch(api: ScantonomousClient, stage: str, cache: Cache | None, *, now: float) -> str:
    """Ask ``/mailbox`` and write the answer to the cache.

    :raises ValueError: On a 304 with no cache to keep, a status other than 200 or 304, or
        a 200 whose body is not an object with an ``items`` list.
    """
    status, etag, body = api.get_conditional(_MAILBOX_PATH, cache.etag if cache else None)
    if status == 304:
        if cache is None:
            raise ValueError("mailbox answered 304 with no cache to keep")
        mailbox_cache.write_cache(stage, Cache(etag=cache.etag, fetched_at=now, items=cache.items))
        return "not_modified"
    if status != 200:
        raise ValueError(f"mailbox answered unexpected status {status}")
    items = _items_from(body)
    mailbox_cache.write_cache(stage, Cache(etag=etag, fetched_at=now, items=items))
    return "updated"


def _items_from(body: Any) -> tuple[CachedItem, ...]:
    """Return the entries of a ``/mailbox`` body whose four kept fields are all text.

    :func:`mailbox_cache.read_cache` filters again, more strictly, when the hook reads.

    :raises ValueError: If *body* is not an object whose ``items`` is a list.
    """
    if not isinstance(body, dict):
        raise ValueError("mailbox body is not an object")
    entries = body.get("items")
    if not isinstance(entries, list):
        raise ValueError("mailbox body has no item list")
    return tuple(
        CachedItem(
            id=entry["id"],
            repository=entry["repository"],
            severity=entry["severity"],
            created_at=entry["created_at"],
        )
        for entry in entries
        if isinstance(entry, dict) and all(isinstance(entry.get(f), str) for f in _ITEM_FIELDS)
    )


def _delete_old_markers(stage: str) -> None:
    """Delete ``told/`` markers last modified more than ``MAX_ITEM_AGE_DAYS`` days ago.

    Only an entry whose whole name matches :data:`mailbox_cache.MARKER_NAME` counts as a
    marker; any other entry is left alone, however old. A missing directory, or no home
    directory, is skipped; so is a marker that cannot be read or deleted.

    :raises ValueError: If *stage* is not in :data:`mailbox_cache.STAGES`.
    """
    oldest = time.time() - mailbox_cache.MAX_ITEM_AGE_DAYS * _SECONDS_PER_DAY
    try:
        markers: list[Path] = list((mailbox_cache.mailbox_dir(stage) / _TOLD_DIR).iterdir())
    except OSError:
        return
    for marker in markers:
        try:
            if (
                mailbox_cache.MARKER_NAME.fullmatch(marker.name) is not None
                and marker.lstat().st_mtime < oldest
            ):
                marker.unlink()
        except OSError:
            continue
