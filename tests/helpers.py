from __future__ import annotations

import io
import json
import os
import unittest
import urllib.error
import urllib.request
from typing import Optional
from unittest.mock import patch


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_fixture(name: str) -> dict:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", name)
    with open(path, encoding="utf-8") as fixture:
        return json.load(fixture)


def json_response(data: object, status: int = 200) -> tuple[int, bytes]:
    return status, json.dumps(data).encode("utf-8")


def http_error(status: int, body: object = "", reason: str = "",
               url: str = "https://example.invalid/v2/pods") -> urllib.error.HTTPError:
    if isinstance(body, bytes):
        raw = body
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = json.dumps(body).encode("utf-8")
    return urllib.error.HTTPError(url, status, reason, None, io.BytesIO(raw))


class FakeResponse:
    def __init__(self, status: int, body: bytes,
                 read_error: Optional[Exception] = None,
                 expose_status: bool = True) -> None:
        self._status = status
        if expose_status:
            self.status = status
        self.body = body
        self.read_error = read_error
        self.closed = False

    def getcode(self) -> int:
        return self._status

    def read(self) -> bytes:
        if self.read_error is not None:
            raise self.read_error
        return self.body

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.closed = True


def _decode(data: Optional[bytes]) -> object:
    if data is None:
        return None
    text = data.decode("utf-8")
    try:
        return json.loads(text)
    except ValueError:
        return text


class FakeUrlopen:
    """Record requests and replay (status, bytes), responses, or exceptions."""

    def __init__(self, outcomes: list[object]) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[dict] = []
        self.requests = self.calls
        self.raw_requests: list[urllib.request.Request] = []
        self.responses: list[FakeResponse] = []

    def __call__(self, request: urllib.request.Request,
                 timeout: Optional[float] = None) -> FakeResponse:
        self.raw_requests.append(request)
        self.calls.append({
            "method": request.get_method(), "full_url": request.full_url,
            "headers": dict(request.header_items()),
            "body": _decode(request.data),
            "timeout": timeout,
        })
        if not self.outcomes:
            raise AssertionError("FakeUrlopen called more times than scripted")
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        response = outcome if isinstance(outcome, FakeResponse) else FakeResponse(*outcome)
        self.responses.append(response)
        return response


class FakeClock:
    def __init__(self, start: float = 0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        if seconds < 0:
            raise AssertionError("negative sleep")
        self.sleeps.append(seconds)
        self.now += seconds


class OfflineTestCase(unittest.TestCase):
    """Fail closed if a test forgets to mock HTTP or a TCP connection."""

    def setUp(self) -> None:
        super().setUp()
        for target in ("tailscalekit.client.urllib.request.urlopen",):
            guard = patch(target, side_effect=AssertionError("unmocked network: " + target))
            guard.start()
            self.addCleanup(guard.stop)

    def mock_http(self, outcomes: list[object]) -> FakeUrlopen:
        # Close any HTTPError the client never consumed, so Python 3.14+ doesn't emit a
        # ResourceWarning later (onto whatever stderr a CLI test happens to be capturing).
        for outcome in outcomes:
            if isinstance(outcome, urllib.error.HTTPError):
                self.addCleanup(outcome.close)
        fake = FakeUrlopen(outcomes)
        mocked = patch("tailscalekit.client.urllib.request.urlopen", fake)
        mocked.start()
        self.addCleanup(mocked.stop)
        return fake

    def mock_clock(self, start: float = 0) -> FakeClock:
        clock = FakeClock(start)
        for name in ("monotonic", "sleep"):
            mocked = patch("tailscalekit.client.time." + name, getattr(clock, name))
            mocked.start()
            self.addCleanup(mocked.stop)
        return clock
