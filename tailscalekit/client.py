"""Standard-library Tailscale API client: devices, auth keys, waiting for a node to come online.

Live-verified shapes (2026-12-01):
  GET  /tailnet/-/devices -> {"devices": [{"addresses", "id", "nodeId", "name", "hostname",
                               "connectedToControl", "lastSeen", "authorized", ...}]}
  POST /tailnet/-/keys    -> {"id", "key": "tskey-auth-…", "keyType": "auth", "expirySeconds",
                               "created", "expires", "capabilities", "description", "userId"}
  DELETE /tailnet/-/keys/{id} -> 200, and again 200; afterwards GET still returns 200 with
                               "revoked": <ts>, "invalid": true, and the key leaves the list.
  Errors are {"message": "..."}; a bad token is 401 "API token invalid".
"""
from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Iterable, Optional, Union

from . import __version__

DEFAULT_API_URL = "https://api.tailscale.com/api/v2"
_SECRET_RE = re.compile(r"tskey-[A-Za-z]+-[A-Za-z0-9_-]+")
_HIDDEN_DEVICE_FIELDS = ("machineKey", "nodeKey", "tailnetLockKey")


class TailscaleError(RuntimeError):
    def __init__(self, message: str, status: Optional[int] = None, body: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.body = body[:500]


class TailscaleTimeoutError(TailscaleError):
    """Raised by wait_online when the deadline passes; status is always None."""

    def __init__(self, message: str) -> None:
        super().__init__(message)


def redact(text: str, *secrets: Optional[str]) -> str:
    """Remove every tskey-* token plus any explicitly given secret from text."""
    for secret in secrets:
        if secret and len(secret) >= 8:
            text = text.replace(secret, "[REDACTED]")
    return _SECRET_RE.sub("[REDACTED]", text)


def device_ip(device: object, version: int = 4) -> Optional[str]:
    """The device's tailnet address (100.x for IPv4, fd7a: for IPv6), or None."""
    if not isinstance(device, dict) or not isinstance(device.get("addresses"), list):
        return None
    for address in device["addresses"]:
        if not isinstance(address, str):
            continue
        if version == 4 and address.count(".") == 3:
            return address
        if version == 6 and ":" in address:
            return address
    return None


def public_device(device: dict) -> dict:
    """A copy of a device without node/machine/lock keys (safe to print)."""
    return {k: v for k, v in device.items() if k not in _HIDDEN_DEVICE_FIELDS}


def _parse_time(value: object) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def policy_allows_all(policy: object) -> bool:
    """True when a tailnet policy (parsed JSON) lets any source reach any destination.

    Looks for the default-allow ACL rule ({"action":"accept","src":["*"],"dst":["*:*"]})
    and the equivalent grant ({"src":["*"],"dst":["*"],"ip":["*"]}).
    """
    if not isinstance(policy, dict):
        return False
    for rule in policy.get("acls") or []:
        if (isinstance(rule, dict) and rule.get("action") == "accept"
                and "*" in (rule.get("src") or []) and "*:*" in (rule.get("dst") or [])):
            return True
    for grant in policy.get("grants") or []:
        if (isinstance(grant, dict) and "*" in (grant.get("src") or [])
                and "*" in (grant.get("dst") or []) and "*" in (grant.get("ip") or [])):
            return True
    return False


def _error_message(method: str, path: str, status: int, body: str, reason: object = "") -> str:
    prefix = f"{method} {path} → HTTP {status}"
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict) and isinstance(data.get("message"), str) and data["message"]:
        return f"{prefix}: {data['message']}"
    detail = " ".join((body or str(reason or "")).split())[:200]
    return f"{prefix}: {detail}" if detail else prefix


def _is_transient(error: TailscaleError) -> bool:
    return error.status is None or error.status == 429 or error.status >= 500


def _positive_seconds(value: Union[int, float], name: str) -> None:
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not 0 < value < float("inf")):
        raise ValueError(f"{name} must be a finite number greater than zero")


def _segment(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty str")
    return urllib.parse.quote(value, safe="")


class Tailscale:
    """Tailscale API v2 client.

    Credentials, in order: ``api_key=`` / ``oauth_client_id=`` + ``oauth_client_secret=``
    arguments; else the ``TS_OAUTH_CLIENT_ID`` + ``TS_OAUTH_CLIENT_SECRET`` environment pair
    (recommended: scoped, non-expiring); else ``TS_API_KEY`` (a personal key: full admin,
    expires within 90 days). ``tailnet`` defaults to ``TS_TAILNET`` or ``"-"`` (the
    credential's own tailnet).
    """

    def __init__(self, api_key: Optional[str] = None, *,
                 oauth_client_id: Optional[str] = None, oauth_client_secret: Optional[str] = None,
                 tailnet: Optional[str] = None, base_url: Optional[str] = None,
                 timeout: float = 30) -> None:
        _positive_seconds(timeout, "timeout")
        if api_key is None and oauth_client_id is None and oauth_client_secret is None:
            oauth_client_id = os.environ.get("TS_OAUTH_CLIENT_ID") or None
            oauth_client_secret = os.environ.get("TS_OAUTH_CLIENT_SECRET") or None
            if not (oauth_client_id and oauth_client_secret):
                oauth_client_id = oauth_client_secret = None
                api_key = os.environ.get("TS_API_KEY") or None
        if api_key is not None and not isinstance(api_key, str):
            raise TypeError("api_key must be a str")
        if (oauth_client_id is None) != (oauth_client_secret is None):
            raise TailscaleError("an OAuth client needs both a client id and a client secret")
        if not api_key and not oauth_client_id:
            raise TailscaleError(
                "no Tailscale credential: set TS_API_KEY, or TS_OAUTH_CLIENT_ID and "
                "TS_OAUTH_CLIENT_SECRET"
            )
        url = base_url if base_url is not None else (os.environ.get("TS_API_URL") or DEFAULT_API_URL)
        if not isinstance(url, str) or not url.rstrip("/"):
            raise ValueError("base_url must be a non-empty str")
        net = tailnet if tailnet is not None else (os.environ.get("TS_TAILNET") or "-")
        self._api_key = api_key or None
        self._client_id = oauth_client_id
        self._client_secret = oauth_client_secret
        self._token: Optional[str] = None
        self._token_expires = 0.0
        self.base_url = url.rstrip("/")
        self.tailnet = _segment(net, "tailnet")
        self.timeout = timeout

    @property
    def uses_oauth(self) -> bool:
        return self._client_id is not None

    def __repr__(self) -> str:
        kind = "oauth" if self.uses_oauth else "api_key"
        return f"Tailscale(base_url={self.base_url!r}, tailnet={self.tailnet!r}, auth={kind!r})"

    def _redact(self, text: str) -> str:
        return redact(text, self._api_key, self._client_secret, self._token)

    # ----- transport -------------------------------------------------------------------

    def _bearer(self) -> str:
        if self._api_key:
            return self._api_key
        if self._token and time.monotonic() < self._token_expires:
            return self._token
        form = urllib.parse.urlencode({
            "client_id": self._client_id, "client_secret": self._client_secret,
        }).encode("ascii")
        status, data = self._send("POST", "/oauth/token", form,
                                  "application/x-www-form-urlencoded", auth=False)
        token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise TailscaleError(self._redact(f"POST /oauth/token → HTTP {status}: no access_token"),
                                 status=status)
        lifetime = data.get("expires_in") if isinstance(data.get("expires_in"), (int, float)) else 3600
        self._token = token
        self._token_expires = time.monotonic() + max(lifetime - 60, 30)
        return token

    def _send(self, method: str, path: str, payload: Optional[bytes], content_type: str,
              auth: bool = True) -> tuple[int, object]:
        headers = {"Accept": "application/json",
                   "User-Agent": f"tailscalekit/{__version__} (+https://github.com/kcherry497/tailscale-kit)"}
        if payload is not None:
            headers["Content-Type"] = content_type
        if auth:
            headers["Authorization"] = "Bearer " + self._bearer()
        request = urllib.request.Request(self.base_url + path, data=payload, method=method,
                                         headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status = getattr(response, "status", None)
                if status is None:
                    status = response.getcode()
                raw = response.read()
        except urllib.error.HTTPError as error:
            try:
                text = error.read().decode("utf-8", errors="replace")
            except Exception:
                text = ""
            finally:
                error.close()
            if error.code == 401 and self._token:
                self._token = None          # force a fresh OAuth token next time
            raise TailscaleError(
                self._redact(_error_message(method, path, error.code, text, error.reason)),
                status=error.code, body=self._redact(text),
            ) from None
        except (urllib.error.URLError, TimeoutError, ConnectionError,
                OSError, http.client.HTTPException) as error:
            raise TailscaleError(self._redact(f"{method} {path} → {type(error).__name__}: {error}")) from None
        if not raw:
            return status, {}
        text = raw.decode("utf-8", errors="replace")
        try:
            return status, json.loads(text)
        except ValueError:
            raise TailscaleError(self._redact(f"{method} {path} → HTTP {status}: invalid JSON response"),
                                 status=status, body=self._redact(text)) from None

    def _request(self, method: str, path: str, body: Optional[dict] = None) -> tuple[int, object]:
        try:
            payload = json.dumps(body).encode("utf-8") if body is not None else None
        except (TypeError, ValueError) as error:
            raise ValueError(f"{method} {path}: invalid request body ({error})") from None
        return self._send(method, path, payload, "application/json")

    def _shape_error(self, method: str, path: str, status: int, data: object,
                     expected: str) -> TailscaleError:
        return TailscaleError(self._redact(f"{method} {path} → HTTP {status}: expected {expected}"),
                              status=status, body=self._redact(repr(data)))

    # ----- devices ---------------------------------------------------------------------

    def list_devices(self) -> list[dict]:
        path = f"/tailnet/{self.tailnet}/devices"
        status, data = self._request("GET", path)
        devices = data.get("devices") if isinstance(data, dict) else None
        if not isinstance(devices, list) or any(not isinstance(d, dict) for d in devices):
            raise self._shape_error("GET", path, status, data, "a dict with a devices list of dicts")
        return devices

    def get_device(self, device_id: str) -> Optional[dict]:
        path = "/device/" + _segment(device_id, "device_id")
        try:
            status, data = self._request("GET", path)
        except TailscaleError as error:
            if error.status == 404:
                return None
            raise
        if not isinstance(data, dict):
            raise self._shape_error("GET", path, status, data, "a device dict")
        return data

    def find_device(self, hostname: str, *, created_after: object = None,
                    tag: Optional[str] = None) -> Optional[dict]:
        """First device whose hostname matches (case-insensitive), optionally created after a
        time and carrying a tag. Tailscale may append "-1", "-2" to a duplicate hostname;
        those count as matches too, newest first."""
        if not isinstance(hostname, str) or not hostname:
            raise ValueError("hostname must be a non-empty str")
        after = _parse_time(created_after) if created_after is not None else None
        if created_after is not None and after is None:
            raise ValueError("created_after must be a datetime or an ISO-8601 string")
        wanted = hostname.lower()
        dup = re.compile(re.escape(wanted) + r"-\d+$")
        matches = []
        for device in self.list_devices():
            name = str(device.get("hostname") or "").lower()
            if name != wanted and not dup.match(name):
                continue
            if tag is not None and tag not in (device.get("tags") or []):
                continue
            created = _parse_time(device.get("created"))
            if after is not None and (created is None or created <= after):
                continue
            matches.append((created or datetime.min.replace(tzinfo=timezone.utc), device))
        if not matches:
            return None
        exact = [m for m in matches if str(m[1].get("hostname") or "").lower() == wanted]
        pool = exact or matches
        return max(pool, key=lambda m: m[0])[1]

    def delete_device(self, device_id: str) -> int:
        path = "/device/" + _segment(device_id, "device_id")
        try:
            status, _ = self._request("DELETE", path)
        except TailscaleError as error:
            if error.status == 404:
                return 404
            raise
        return status

    # ----- auth keys -------------------------------------------------------------------

    def create_auth_key(self, *, reusable: bool = False, ephemeral: bool = True,
                        preauthorized: bool = True, tags: Optional[Iterable[str]] = None,
                        expiry_seconds: int = 900, description: str = "tailscalekit") -> dict:
        """Mint a device auth key. Defaults are the safe ones for handing to a machine you do
        not fully trust: single-use, ephemeral, pre-approved, 15-minute expiry.

        Returns the API response: {"id", "key", "expires", ...}. The ``key`` value is the only
        copy; nothing in tailscalekit logs or prints it except where you ask for it.
        """
        for name, flag in (("reusable", reusable), ("ephemeral", ephemeral),
                           ("preauthorized", preauthorized)):
            if not isinstance(flag, bool):
                raise TypeError(f"{name} must be a bool")
        tag_list = list(tags) if tags is not None else []
        if any(not isinstance(t, str) or not t.startswith("tag:") or len(t) < 5 for t in tag_list):
            raise ValueError('tags must look like "tag:name"')
        if self.uses_oauth and not tag_list:
            raise ValueError("keys minted with an OAuth client must carry at least one tag")
        if (isinstance(expiry_seconds, bool) or not isinstance(expiry_seconds, int)
                or not 1 <= expiry_seconds <= 90 * 24 * 3600):
            raise ValueError("expiry_seconds must be an int between 1 and 7776000 (90 days)")
        if not isinstance(description, str) or len(description) > 50:
            raise ValueError("description must be a str of at most 50 characters")
        create = {"reusable": reusable, "ephemeral": ephemeral, "preauthorized": preauthorized}
        if tag_list:
            create["tags"] = tag_list
        body = {"capabilities": {"devices": {"create": create}},
                "expirySeconds": expiry_seconds, "description": description}
        path = f"/tailnet/{self.tailnet}/keys"
        status, data = self._request("POST", path, body)
        if (not isinstance(data, dict) or not isinstance(data.get("id"), str) or not data["id"]
                or not isinstance(data.get("key"), str) or not data["key"].startswith("tskey-")):
            raise TailscaleError(f"POST {path} → HTTP {status}: response has no key id/value",
                                 status=status)
        return data

    def list_keys(self) -> list[dict]:
        path = f"/tailnet/{self.tailnet}/keys"
        status, data = self._request("GET", path)
        keys = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(keys, list) or any(not isinstance(k, dict) for k in keys):
            raise self._shape_error("GET", path, status, data, "a dict with a keys list of dicts")
        return keys

    def get_key(self, key_id: str) -> Optional[dict]:
        path = f"/tailnet/{self.tailnet}/keys/" + _segment(key_id, "key_id")
        try:
            status, data = self._request("GET", path)
        except TailscaleError as error:
            if error.status == 404:
                return None
            raise
        if not isinstance(data, dict):
            raise self._shape_error("GET", path, status, data, "a key dict")
        data.pop("key", None)       # never carry a secret around by accident
        return data

    def revoke_key(self, key_id: str) -> int:
        path = f"/tailnet/{self.tailnet}/keys/" + _segment(key_id, "key_id")
        try:
            status, _ = self._request("DELETE", path)
        except TailscaleError as error:
            if error.status == 404:
                return 404
            raise
        return status

    def key_revoked(self, key_id: str) -> bool:
        """True when the key can no longer be used. The API keeps revoked keys readable
        (HTTP 200 with "invalid": true and a "revoked" timestamp), so status alone proves nothing."""
        key = self.get_key(key_id)
        if key is None:
            return True
        return key.get("invalid") is True or bool(key.get("revoked"))

    # ----- policy ----------------------------------------------------------------------

    def get_policy(self) -> dict:
        path = f"/tailnet/{self.tailnet}/acl"
        status, data = self._request("GET", path)
        if not isinstance(data, dict):
            raise self._shape_error("GET", path, status, data, "a policy dict")
        return data

    # ----- waiting ---------------------------------------------------------------------

    def wait_online(self, hostname: str, timeout: float = 240, poll: float = 5, *,
                    created_after: object = None, tag: Optional[str] = None) -> dict:
        """Poll until a matching device is connected to the control plane; return it.
        Transport errors, 429 and 5xx are retried until the deadline."""
        _positive_seconds(timeout, "timeout")
        _positive_seconds(poll, "poll")
        deadline = time.monotonic() + timeout
        last = "not seen yet"
        while True:
            try:
                device = self.find_device(hostname, created_after=created_after, tag=tag)
            except TailscaleError as error:
                if not _is_transient(error):
                    raise
                device, last = None, str(error)
            else:
                if device is not None:
                    if device.get("connectedToControl") is True and device_ip(device):
                        return device
                    last = "seen, not connected yet"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TailscaleTimeoutError(
                    self._redact(f"{hostname!r} not online after {timeout:g}s ({last})"))
            time.sleep(min(poll, remaining))
