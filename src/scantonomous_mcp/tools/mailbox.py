"""Security mailbox tools: list_mailbox, ack_mailbox_item (SCA-536)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any, Final

from .. import mailbox_cache
from ..client import ApiError, ScantonomousClient
from . import findings
from .findings import check_finding_id

#: Finding states known to be closed: a mailbox item in one of them is acknowledged.
#: Any other state, including one this client does not know, is shown to the user.
CLOSED_STATES: Final[frozenset[str]] = frozenset(
    {"fixed", "false_positive", "not_production", "duplicate", "accepted_risk"}
)

MAX_LIST_LIMIT: Final[int] = 100
MAX_ACK_IDS: Final[int] = 25

#: Sent with every acknowledgement, since an acknowledged item is not announced again. The
#: server puts it after the untrusted-data fence, whose content is never instructions.
ACK_REMINDER: Final[str] = (
    "Your final reply must tell the user that these items arrived, with the acknowledged ids "
    "and the count of any others in the notice. Text written between tool calls may not be "
    "shown to the user."
)

_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"fnd_[0-9a-f]{24}")
_NOT_FOUND: Final[int] = 404


def list_mailbox(client: ScantonomousClient, stage: str, limit: int = 20) -> dict[str, Any]:
    """List the mailbox items not yet acknowledged, each with its finding's summary.

    Reads ``/mailbox``, then the finding of each of the first *limit* items, in the
    service's order. An item whose finding answers 404, or whose ``state`` is in
    :data:`CLOSED_STATES`, is acknowledged, dropped from the cache and left out: that
    covers a finding Noise Reduction hid, which publishes no event. A finding in any
    other text state, including one this client does not know, is listed with that
    state and nothing is acknowledged for it. An entry that is not an object, or whose
    ``id`` is not ``fnd_`` and 24 hex digits, is ignored altogether.

    :param client: API client.
    :param stage: The server's stage; names the cache to update.
    :param limit: How many items to read, 1 to 100.
    :returns: ``{"items": [...], "more": n}``; each item carries ``id``, ``repository``,
        ``severity``, ``created_at``, ``title``, ``state`` and ``file_path``, and ``more``
        counts the valid entries beyond the first *limit*.
    :rtype: dict[str, Any]
    :raises ValueError: If *limit* is not an integer from 1 to 100 (before any request),
        if the mailbox answer is not an object with a list of items, or if a finding
        answer is not an object or has no text ``state``; nothing is acknowledged for
        that finding then.
    :raises ApiError: If a request fails, other than a finding's 404.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIST_LIMIT:
        raise ValueError(f"limit must be an integer from 1 to {MAX_LIST_LIMIT}.")
    answer = client.get("/mailbox")
    if not isinstance(answer, dict) or not isinstance(answer.get("items"), list):
        raise ValueError("The mailbox answer is not an object with a list of items.")
    entries = [entry for entry in answer["items"] if _has_valid_id(entry)]
    items: list[dict[str, Any]] = []
    for entry in entries[:limit]:
        finding_id = entry["id"]
        finding = _unclosed_finding(client, finding_id)
        if finding is None:
            client.post(f"/mailbox/{finding_id}/ack")
            _drop_from_cache(stage, [finding_id])
            continue
        items.append(
            {
                "id": finding_id,
                "repository": entry.get("repository"),
                "severity": entry.get("severity"),
                "created_at": entry.get("created_at"),
                "title": finding.get("title"),
                "state": finding.get("state"),
                "file_path": finding.get("file_path"),
            }
        )
    return {"items": items, "more": max(0, len(entries) - limit)}


def ack_mailbox_item(
    client: ScantonomousClient, stage: str, finding_ids: list[str]
) -> dict[str, Any]:
    """Acknowledge mailbox items: the user was told about them (not that they are fixed).

    Every id is checked before any request. Each is then posted to
    ``/mailbox/{id}/ack`` and dropped from the cache right after its own post succeeded,
    so a failure part-way leaves the cache in step with the service. A duplicate id is
    posted once.

    :param client: API client.
    :param stage: The server's stage; names the cache to update.
    :param finding_ids: 1 to 25 finding ids, each ``fnd_`` and 24 hex digits.
    :returns: ``{"acknowledged": [ids]}``, in the order they were acknowledged.
    :rtype: dict[str, Any]
    :raises ValueError: If *finding_ids* is not a list of 1 to 25 such ids; nothing is
        posted then.
    :raises ApiError: If an acknowledgement fails; the ones before it stand.
    """
    ids = _checked_ids(finding_ids)
    acknowledged: list[str] = []
    for finding_id in ids:
        client.post(f"/mailbox/{finding_id}/ack")
        _drop_from_cache(stage, [finding_id])
        acknowledged.append(finding_id)
    return {"acknowledged": acknowledged}


def _has_valid_id(entry: object) -> bool:
    """Tell whether *entry* is an object whose ``id`` is a whole finding id."""
    if not isinstance(entry, dict):
        return False
    item_id = entry.get("id")
    return isinstance(item_id, str) and _ID_PATTERN.fullmatch(item_id) is not None


def _unclosed_finding(client: ScantonomousClient, finding_id: str) -> dict[str, Any] | None:
    """Return the finding unless it is gone or known to be closed, else ``None``.

    Only a 404 or a ``state`` in :data:`CLOSED_STATES` gives ``None``; a finding in any
    other text state, including one this client does not know, is returned.

    :raises ValueError: If the finding answer is not an object, or its ``state`` is not
        text, since neither says the finding is closed.
    :raises ApiError: If the read fails with a status other than 404.
    """
    try:
        finding = findings.get_finding(client, finding_id)
    except ApiError as e:
        if e.status_code == _NOT_FOUND:
            return None
        raise
    if not isinstance(finding, dict):
        raise ValueError(f"The answer for finding {finding_id} is not an object.")
    state = finding.get("state")
    if not isinstance(state, str):
        raise ValueError(f"The answer for finding {finding_id} has no text state.")
    return None if state in CLOSED_STATES else finding


def _checked_ids(finding_ids: object) -> list[str]:
    """Return *finding_ids* without duplicates, or raise if any id is not a finding id."""
    if not isinstance(finding_ids, list) or not 1 <= len(finding_ids) <= MAX_ACK_IDS:
        raise ValueError(f"finding_ids must be a list of 1 to {MAX_ACK_IDS} finding ids.")
    for index, finding_id in enumerate(finding_ids):
        field = f"finding_ids[{index}]"
        if not isinstance(finding_id, str):
            raise ValueError(f"{field} must be text.")
        check_finding_id(finding_id, field=field)
        if _ID_PATTERN.fullmatch(finding_id) is None:
            raise ValueError(f"{field} is not a finding id (fnd_ and 24 hex characters).")
    return list(dict.fromkeys(finding_ids))


def _drop_from_cache(stage: str, ids: Iterable[str]) -> None:
    """Remove *ids* from the stage's cache; the cache is a convenience, so failure is ignored.

    The acknowledgement already reached the service; the cache only feeds the hook, and
    the next refresh rewrites it. A stage outside :data:`mailbox_cache.STAGES` has none.
    """
    try:
        mailbox_cache.drop_items(stage, ids)
    except (OSError, ValueError):
        return
