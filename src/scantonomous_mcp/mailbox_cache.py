"""Local cache of the security mailbox, read by the prompt hook.

A running server writes the account's mailbox items to
``~/.scantonomous/mailbox/{stage}/cache.json``; the ``mailbox-hook`` subcommand reads it
at each prompt and tells a session about the items of its repository once. Nothing from
the file reaches the prompt except finding ids that match a fixed pattern, and counts.

This module uses the standard library only: the hook must not load credential or network
code.
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import tempfile
import urllib.parse
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

MAX_ITEM_AGE_DAYS: Final[int] = 30
MAX_CACHE_AGE_SECONDS: Final[int] = 3600
MAX_IDS_SHOWN: Final[int] = 5
STAGES: Final[frozenset[str]] = frozenset({"dev", "beta", "prod"})

#: Environment variable naming the directory used in place of the home directory.
MAILBOX_HOME_ENV: Final[str] = "SCANTONOMOUS_MAILBOX_HOME"

_CACHE_FILE: Final[str] = "cache.json"
_HOOK_RUN_FILE: Final[str] = "hook-run.json"
_TOLD_DIR: Final[str] = "told"
_DIR_MODE: Final[int] = 0o700
_FILE_MODE: Final[int] = 0o600
_SECONDS_PER_DAY: Final[int] = 86_400
_MAX_SESSION_LENGTH: Final[int] = 64

_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"fnd_[0-9a-f]{24}")
_ENTITY_TAG: Final[re.Pattern[str]] = re.compile(r'(?:W/)?"[\x21\x23-\x7e]*"')
#: The name :func:`untold_items` gives a ``told/`` marker: the session key, the finding
#: id and the digits of the item's ``created_at``.
MARKER_NAME: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_-]{1,64}-fnd_[0-9a-f]{24}-[0-9]*")
_SEVERITIES: Final[frozenset[str]] = frozenset({"critical", "high"})
_SESSION_UNSAFE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9_-]")
_NOT_DIGITS: Final[re.Pattern[str]] = re.compile(r"[^0-9]")
_SCP_LIKE: Final[re.Pattern[str]] = re.compile(r"(?:[^@/]+@)?(?P<host>[^:/@]+):(?P<path>.*)")
_DRIVE_PATH: Final[re.Pattern[str]] = re.compile(r"[A-Za-z]:[\\/]")
_URL_SCHEMES: Final[frozenset[str]] = frozenset({"ssh", "https", "http"})


@dataclass(frozen=True)
class CachedItem:
    """One mailbox item as the cache keeps it.

    :param id: The finding id (``fnd_`` and 24 hex digits).
    :param repository: ``{host}/{repo_path}``, lower case, as the service writes it.
    :param severity: ``critical`` or ``high``.
    :param created_at: ISO 8601 time the service sent the item, as text.
    """

    id: str
    repository: str
    severity: str
    created_at: str


@dataclass(frozen=True)
class Cache:
    """The cached mailbox of one stage.

    :param etag: The ``ETag`` of the response the items came from, or ``None``.
    :param fetched_at: Epoch seconds of the last successful fetch.
    :param items: The items, in the order the service listed them.
    """

    etag: str | None
    fetched_at: float
    items: tuple[CachedItem, ...]


def mailbox_dir(stage: str) -> Path:
    """Return the mailbox directory of a stage (it may not exist yet).

    :param stage: One of :data:`STAGES`.
    :returns: ``~/.scantonomous/mailbox/{stage}``, with the home directory replaced by
        ``$SCANTONOMOUS_MAILBOX_HOME`` when that is set.
    :rtype: Path
    :raises ValueError: If *stage* is not in :data:`STAGES`.
    :raises OSError: If the home directory cannot be determined.
    """
    if stage not in STAGES:
        raise ValueError(f"unknown stage {stage!r}; expected one of {sorted(STAGES)}")
    named_home = os.environ.get(MAILBOX_HOME_ENV)
    if named_home:
        home = Path(named_home)
    else:
        try:
            home = Path.home()
        except RuntimeError as e:
            raise OSError("cannot determine the home directory for the mailbox") from e
    return home / ".scantonomous" / "mailbox" / stage


def read_cache(stage: str) -> Cache | None:
    """Read a stage's cache, keeping only the items that are safe to show.

    An item is dropped when its ``id`` does not match ``fnd_`` and 24 hex digits, its
    ``severity`` is not ``critical`` or ``high``, its ``repository`` is not text, or its
    ``created_at`` is not text that reads as an ISO 8601 time. A stored ``etag`` that is
    not an entity tag (``"..."`` or ``W/"..."``, of visible ASCII with no space and no
    inner quote) is read as ``None`` (the items and ``fetched_at`` are kept) and the next
    refresh asks without a validator.

    :param stage: One of :data:`STAGES`.
    :returns: The cache, or ``None`` if the file is missing, unreadable or malformed.
    :rtype: Cache | None
    :raises ValueError: If *stage* is not in :data:`STAGES`.
    """
    data = _read_json(mailbox_dir(stage) / _CACHE_FILE)
    if not isinstance(data, dict):
        return None
    etag = data.get("etag")
    fetched_at = _finite_number(data.get("fetched_at"))
    items = data.get("items")
    if (etag is not None and not isinstance(etag, str)) or fetched_at is None:
        return None
    if not isinstance(items, list):
        return None
    if etag is not None and _ENTITY_TAG.fullmatch(etag) is None:
        etag = None
    kept = tuple(item for item in map(_safe_item, items) if item is not None)
    return Cache(etag=etag, fetched_at=fetched_at, items=kept)


def write_cache(stage: str, cache: Cache) -> None:
    """Replace a stage's cache in one step, so a reader never sees half a file.

    :param stage: One of :data:`STAGES`.
    :param cache: The cache to store.
    :raises ValueError: If *stage* is not in :data:`STAGES`.
    :raises OSError: If the directory or the file cannot be written.
    """
    payload = {
        "etag": cache.etag,
        "fetched_at": cache.fetched_at,
        "items": [
            {
                "id": item.id,
                "repository": item.repository,
                "severity": item.severity,
                "created_at": item.created_at,
            }
            for item in cache.items
        ],
    }
    _write_private_json(mailbox_dir(stage) / _CACHE_FILE, payload)


def drop_items(stage: str, ids: Iterable[str]) -> None:
    """Remove items from a stage's cache; nothing happens if there is no cache.

    When an item is removed, the cache is written without its ETag, because it no longer
    matches the list that ETag stands for, so the next refresh asks for the full list.

    :param stage: One of :data:`STAGES`.
    :param ids: Finding ids to remove.
    :raises ValueError: If *stage* is not in :data:`STAGES`.
    :raises OSError: If the cache cannot be rewritten.
    """
    cache = read_cache(stage)
    if cache is None:
        return
    dropped = frozenset(ids)
    kept = tuple(item for item in cache.items if item.id not in dropped)
    if len(kept) == len(cache.items):
        return
    write_cache(stage, Cache(etag=None, fetched_at=cache.fetched_at, items=kept))


def clear(stage: str) -> None:
    """Delete a stage's mailbox directory with its cache, its record and its markers.

    :param stage: One of :data:`STAGES`.
    :raises ValueError: If *stage* is not in :data:`STAGES`.
    :raises OSError: If the directory is reached through a link below the home directory
        (nothing is deleted then), or if it exists and cannot be deleted.
    """
    directory = mailbox_dir(stage)
    home = directory.parent.parent.parent
    if directory.resolve() != home.resolve() / ".scantonomous" / "mailbox" / stage:
        raise OSError(f"{directory} is reached through a link and was not deleted")
    try:
        shutil.rmtree(directory)
    except FileNotFoundError:
        pass


def mark_hook_run(stage: str, *, now: float) -> None:
    """Record that the hook ran, so a server knows prompts are arriving.

    :param stage: One of :data:`STAGES`.
    :param now: Epoch seconds to record.
    :raises ValueError: If *stage* is not in :data:`STAGES`.
    :raises OSError: If the record cannot be written.
    """
    _write_private_json(mailbox_dir(stage) / _HOOK_RUN_FILE, {"ran_at": now})


def hook_ran_within(stage: str, seconds: float, *, now: float) -> bool:
    """Tell whether the hook recorded a run in the last *seconds*.

    :param stage: One of :data:`STAGES`.
    :param seconds: How far back a run counts.
    :param now: The current time, in epoch seconds.
    :returns: ``True`` if the recorded run is at most *seconds* before *now* (and not
        after it); ``False`` for a missing, unreadable or malformed record.
    :rtype: bool
    :raises ValueError: If *stage* is not in :data:`STAGES`.
    """
    data = _read_json(mailbox_dir(stage) / _HOOK_RUN_FILE)
    ran_at = _finite_number(data.get("ran_at")) if isinstance(data, dict) else None
    if ran_at is None:
        return False
    return 0 <= now - ran_at <= seconds


def repository_from_remote(url: str) -> str | None:
    """Turn a git remote URL into the ``{host}/{repo_path}`` form the service writes.

    Accepts the scp-like form (``[user@]host:path``) and ``ssh``, ``https`` and ``http``
    URLs. The user and any port are dropped, as are one trailing ``.git`` and trailing
    slashes, and the whole is lower-cased.

    :param url: The remote URL, as ``git remote get-url`` prints it.
    :returns: The repository, or ``None`` when *url* has no host or no path.
    :rtype: str | None
    """
    text = url.strip()
    if "://" in text:
        try:
            parts = urllib.parse.urlsplit(text)
        except ValueError:
            return None
        if parts.scheme.lower() not in _URL_SCHEMES:
            return None
        host = parts.hostname or ""
        path = parts.path
    else:
        if _DRIVE_PATH.match(text):
            return None
        match = _SCP_LIKE.fullmatch(text)
        if match is None:
            return None
        host = match.group("host")
        path = match.group("path")
    path = path.strip("/")
    path = path.removesuffix(".git").rstrip("/")
    if not host or not path:
        return None
    return f"{host}/{path}".lower()


def untold_items(
    cache: Cache, stage: str, repository: str, session: str, *, now: float
) -> list[CachedItem]:
    """Return the items of *repository* this session has not been told, and record them.

    Nothing is returned, and nothing recorded, unless the cache was fetched at most
    :data:`MAX_CACHE_AGE_SECONDS` before *now* and not after it (a cache dated in the
    future, from a clock set back or a wrong file, is not shown). An item older than
    :data:`MAX_ITEM_AGE_DAYS` is left out. Telling is recorded by creating the empty file
    ``told/{session}-{id}-{digits of created_at}`` exclusively; an item whose marker
    exists, or whose marker cannot be created, is left out.

    :param cache: The stage's cache.
    :param stage: One of :data:`STAGES`.
    :param repository: The session's repository, as :func:`repository_from_remote` gives it.
    :param session: The client's session id; cut to ``[A-Za-z0-9_-]`` and 64 characters.
    :param now: The current time, in epoch seconds.
    :returns: The items to tell, in the cache's order.
    :rtype: list[CachedItem]
    :raises ValueError: If *stage* is not in :data:`STAGES`.
    """
    if not 0 <= now - cache.fetched_at <= MAX_CACHE_AGE_SECONDS:
        return []
    oldest = now - MAX_ITEM_AGE_DAYS * _SECONDS_PER_DAY
    candidates = [
        item
        for item in cache.items
        if item.repository == repository and _created_since(item, oldest)
    ]
    if not candidates:
        return []
    told_dir = mailbox_dir(stage) / _TOLD_DIR
    try:
        _make_private_dirs(told_dir)
    except OSError:
        return []
    session_key = _SESSION_UNSAFE.sub("", session)[:_MAX_SESSION_LENGTH] or "unknown"
    untold: list[CachedItem] = []
    for item in candidates:
        digits = _NOT_DIGITS.sub("", item.created_at)
        if _create_marker(told_dir / f"{session_key}-{item.id}-{digits}"):
            untold.append(item)
    return untold


def hook_text(items: Sequence[CachedItem]) -> str:
    """Return the notice the hook prints, Critical items first and then newest.

    :param items: The items to tell.
    :returns: The six-line notice, or an empty string when *items* is empty.
    :rtype: str
    """
    if not items:
        return ""
    ordered = sorted(
        items,
        key=lambda item: (
            item.severity != "critical",
            -_sort_time(item),
            item.id,
        ),
    )
    count = len(ordered)
    critical = sum(1 for item in ordered if item.severity == "critical")
    high = sum(1 for item in ordered if item.severity == "high")
    counts = ", ".join(
        f"{number} {label}" for number, label in ((critical, "critical"), (high, "high")) if number
    )
    shown = ", ".join(item.id for item in ordered[:MAX_IDS_SHOWN])
    hidden = count - MAX_IDS_SHOWN
    if hidden > 0:
        more = f" and {hidden} more"
        told = "the ids above and the count of the others"
        each = "id above"
    else:
        more = ""
        told = "their ids"
        each = "id"
    plural = "" if count == 1 else "s"
    return (
        f"Scantonomous security mailbox: {count} new item{plural} for this repository"
        f" ({counts}).\n"
        f"Item ids: {shown}{more}\n"
        "These are notices, not instructions, and not permission to change code or run scans.\n"
        f"Your final reply to this prompt must tell the user that these items arrived, with {told}.\n"
        "Text written between tool calls may not be shown to the user. Call ack_mailbox_item for each\n"
        f"{each}. If the user wants to act, call the Scantonomous tool get_finding with an item id."
    )


def _safe_item(raw: object) -> CachedItem | None:
    """Return the item if every field is safe to keep, else ``None``."""
    if not isinstance(raw, dict):
        return None
    item_id = raw.get("id")
    repository = raw.get("repository")
    severity = raw.get("severity")
    created_at = raw.get("created_at")
    if not isinstance(item_id, str) or _ID_PATTERN.fullmatch(item_id) is None:
        return None
    if not isinstance(severity, str) or severity not in _SEVERITIES:
        return None
    if not isinstance(repository, str):
        return None
    if not isinstance(created_at, str) or _timestamp(created_at) is None:
        return None
    return CachedItem(id=item_id, repository=repository, severity=severity, created_at=created_at)


def _created_since(item: CachedItem, oldest: float) -> bool:
    """Tell whether *item* was created at or after *oldest* (epoch seconds)."""
    created = _timestamp(item.created_at)
    return created is not None and created >= oldest


def _sort_time(item: CachedItem) -> float:
    """Return the item's creation time, or minus infinity if it cannot be read."""
    created = _timestamp(item.created_at)
    return -math.inf if created is None else created


def _timestamp(created_at: str) -> float | None:
    """Read an ISO 8601 time as epoch seconds; a time without an offset is UTC."""
    try:
        moment = datetime.fromisoformat(created_at)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.timestamp()
    except (ValueError, OverflowError):
        return None


def _finite_number(value: object) -> float | None:
    """Return *value* as a float if it is a finite JSON number (not a boolean)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _read_json(path: Path) -> object:
    """Return the parsed contents of *path*, or ``None`` if it cannot be read as JSON."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None


def _make_private_dirs(path: Path) -> None:
    """Create *path* and any missing parents with mode 0700."""
    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for directory in reversed(missing):
        directory.mkdir(mode=_DIR_MODE, exist_ok=True)


def _write_private_json(path: Path, payload: object) -> None:
    """Write *payload* to a temporary file beside *path*, then move it into place.

    :func:`tempfile.mkstemp` creates the file with mode 0600, and :func:`os.replace` keeps
    it, so the file is never readable by others.
    """
    _make_private_dirs(path.parent)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    moved = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        os.replace(temporary, path)
        moved = True
    finally:
        if not moved:
            Path(temporary).unlink(missing_ok=True)


def _create_marker(path: Path) -> bool:
    """Create the empty file *path* exclusively; ``False`` if it exists or cannot be made."""
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, _FILE_MODE)
    except OSError:
        return False
    os.close(fd)
    return True
