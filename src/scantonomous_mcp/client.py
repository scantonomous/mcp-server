"""HTTP client for the Scantonomous REST API."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .auth import AuthManager

logger = logging.getLogger(__name__)


class ApiError(Exception):
    """Raised when an API request fails.

    :ivar status_code: HTTP status code from the response.
    :ivar payload: SCA-280 — full parsed JSON response body when the
        server returned JSON, otherwise ``None``. Lets callers read
        structured error fields like ``denied_asset_id``, ``quota``,
        or any future server-side error metadata without re-parsing
        the message string. The legacy ``message`` summary stays in
        the exception args so existing callers and ``str(exc)`` keep
        working unchanged.
    """

    def __init__(
        self,
        status_code: int,
        message: str,
        payload: dict[str, Any] | None = None,
    ) -> None:
        self.status_code = status_code
        self.payload = payload
        super().__init__(f"API error {status_code}: {message}")


class ScantonomousClient:
    """Authenticated HTTP client for the Scantonomous API.

    Uses the AuthManager for automatic token management and refresh.
    Extracts account_id from the JWT token claims.
    """

    def __init__(self, auth: AuthManager) -> None:
        self._auth = auth
        self._http = httpx.Client(timeout=60)
        self._account_id: str | None = None

    @property
    def base_url(self) -> str:
        return self._auth.api_base_url

    def get_account_id(self) -> str:
        """Get the current user's account_id, cached after first fetch."""
        if self._account_id:
            return self._account_id

        profile = self.get("/account/me")
        self._account_id = str(profile["account_id"])
        return self._account_id

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Make an authenticated GET request.

        :param path: API path (e.g. ``/scans/123``).
        :param params: Optional query parameters.
        :returns: Parsed JSON response.
        :raises ApiError: On non-2xx response.
        """
        return self._request("GET", path, params=params)

    def post(self, path: str, body: dict[str, Any] | None = None) -> Any:
        """Make an authenticated POST request.

        :param path: API path.
        :param body: Optional JSON body.
        :returns: Parsed JSON response.
        :raises ApiError: On non-2xx response.
        """
        return self._request("POST", path, json_body=body)

    def patch(self, path: str, body: dict[str, Any] | None = None) -> Any:
        """Make an authenticated PATCH request.

        :param path: API path.
        :param body: Optional JSON body.
        :returns: Parsed JSON response.
        :raises ApiError: On non-2xx response.
        """
        return self._request("PATCH", path, json_body=body)

    def get_conditional(self, path: str, etag: str | None) -> tuple[int, str | None, Any]:
        """Make an authenticated GET that the server may answer with 304 Not Modified.

        :param path: API path (e.g. ``/mailbox``).
        :param etag: The ``ETag`` of the last answer, sent as ``If-None-Match`` exactly as
            stored, or ``None`` to send no such header.
        :returns: ``(304, etag, None)`` when the server answers 304 (no body is read);
            otherwise the status code, the response's ``ETag`` header (or ``None``) and the
            parsed JSON body.
        :rtype: tuple[int, str | None, Any]
        :raises ApiError: On a status of 400 or more.
        """
        token = self._auth.get_id_token()
        headers = {"Authorization": f"Bearer {token}"}
        if etag is not None:
            headers["If-None-Match"] = etag

        resp = self._http.request("GET", f"{self.base_url}{path}", headers=headers)

        if resp.status_code == 304:
            return 304, etag, None
        _raise_for_error(resp)
        return resp.status_code, resp.headers.get("ETag"), resp.json()

    def _request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        token = self._auth.get_id_token()
        url = f"{self.base_url}{path}"

        kwargs: dict[str, Any] = {
            "headers": {"Authorization": f"Bearer {token}"},
        }
        if params:
            kwargs["params"] = params
        if json_body is not None:
            kwargs["json"] = json_body

        resp = self._http.request(method, url, **kwargs)

        _raise_for_error(resp)

        if resp.status_code == 204:
            return {}

        return resp.json()


def _raise_for_error(resp: httpx.Response) -> None:
    """Raise :class:`ApiError` for a response whose status is 400 or more.

    :param resp: The response to check.
    :raises ApiError: If the status code is 400 or more.
    """
    if resp.status_code < 400:
        return
    payload: dict[str, Any] | None = None
    try:
        parsed = resp.json()
    except (json.JSONDecodeError, ValueError):
        detail = resp.text
    else:
        # SCA-280: keep the full structured payload so callers
        # can surface server-side fields like denied_asset_id /
        # quota that the batch policy returns on partial-asset
        # rejections. Non-dict JSON (rare; arrays, etc.) is
        # left as None and falls through to the text detail.
        if isinstance(parsed, dict):
            payload = parsed
            detail = str(parsed.get("message", resp.text))
        else:
            detail = resp.text
    raise ApiError(resp.status_code, detail, payload=payload)
