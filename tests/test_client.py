from __future__ import annotations

import os
import sys
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import tailscalekit  # noqa: E402
from tailscalekit import Tailscale, TailscaleError, TailscaleTimeoutError  # noqa: E402
import helpers  # noqa: E402
from helpers import http_error, json_response, load_fixture  # noqa: E402

API_KEY = "tskey-api-kExampleCNTRL-SECRETSECRETSECRETSECRET"
BASE = "https://api.tailscale.com/api/v2"


class ConstructionTests(unittest.TestCase):
    def test_api_key_from_env(self):
        with patch.dict(os.environ, {"TS_API_KEY": API_KEY}, clear=True):
            ts = Tailscale()
        self.assertFalse(ts.uses_oauth)
        self.assertEqual(ts.tailnet, "-")
        self.assertEqual(ts.base_url, BASE)

    def test_oauth_pair_from_env_wins_over_api_key(self):
        env = {"TS_API_KEY": API_KEY, "TS_OAUTH_CLIENT_ID": "cid", "TS_OAUTH_CLIENT_SECRET": "tskey-client-x-SECRET"}
        with patch.dict(os.environ, env, clear=True):
            self.assertTrue(Tailscale().uses_oauth)

    def test_half_oauth_pair_in_env_falls_back_to_api_key(self):
        with patch.dict(os.environ, {"TS_API_KEY": API_KEY, "TS_OAUTH_CLIENT_ID": "cid"}, clear=True):
            self.assertFalse(Tailscale().uses_oauth)

    def test_missing_credentials_raise_without_secrets(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(TailscaleError) as caught:
                Tailscale()
        self.assertIn("TS_API_KEY", str(caught.exception))

    def test_half_oauth_pair_in_args_rejected(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(TailscaleError):
                Tailscale(oauth_client_id="cid")

    def test_non_str_key_rejected(self):
        with self.assertRaises(TypeError):
            Tailscale(api_key=123)  # type: ignore[arg-type]

    def test_tailnet_and_url_from_env(self):
        env = {"TS_API_KEY": API_KEY, "TS_TAILNET": "example.com", "TS_API_URL": "https://x.test/api/v2/"}
        with patch.dict(os.environ, env, clear=True):
            ts = Tailscale()
        self.assertEqual(ts.tailnet, "example.com")
        self.assertEqual(ts.base_url, "https://x.test/api/v2")

    def test_bad_timeout_rejected(self):
        for value in (0, -1, float("inf"), True, "5"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Tailscale(api_key=API_KEY, timeout=value)  # type: ignore[arg-type]

    def test_repr_has_no_secret(self):
        self.assertNotIn("SECRET", repr(Tailscale(api_key=API_KEY)))


class ClientTestCase(helpers.OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.ts = Tailscale(api_key=API_KEY)

    def assert_call(self, call, method, path):
        self.assertEqual(call["method"], method)
        self.assertEqual(call["full_url"], BASE + path)


class TransportTests(ClientTestCase):
    def test_bearer_auth_and_user_agent(self):
        http = self.mock_http([json_response(load_fixture("devices.json"))])
        self.ts.list_devices()
        headers = {k.lower(): v for k, v in http.calls[0]["headers"].items()}
        self.assertEqual(headers["authorization"], "Bearer " + API_KEY)
        self.assertTrue(headers["user-agent"].startswith("tailscalekit/" + tailscalekit.__version__))

    def test_http_error_uses_message_and_redacts(self):
        self.mock_http([http_error(401, {"message": "API token invalid " + API_KEY})])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.list_devices()
        self.assertEqual(caught.exception.status, 401)
        self.assertIn("API token invalid", str(caught.exception))
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertNotIn("SECRET", caught.exception.body)

    def test_any_tskey_in_error_text_is_redacted(self):
        self.mock_http([http_error(400, {"message": "bad key tskey-auth-kOTHER-abcdef0123456789"})])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.list_devices()
        self.assertNotIn("tskey-auth-kOTHER", str(caught.exception))

    def test_transport_error_wrapped(self):
        self.mock_http([urllib.error.URLError("connection refused")])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.list_devices()
        self.assertIsNone(caught.exception.status)

    def test_invalid_json_raises(self):
        self.mock_http([(200, b"<html>")])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.list_devices()
        self.assertIn("invalid JSON", str(caught.exception))

    def test_non_json_error_body_summarized(self):
        self.mock_http([http_error(502, "Bad Gateway")])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.list_devices()
        self.assertIn("Bad Gateway", str(caught.exception))


class OAuthTests(helpers.OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.ts = Tailscale(oauth_client_id="cid", oauth_client_secret="tskey-client-cid-SECRETSECRET")

    def test_token_exchanged_once_and_cached(self):
        clock = self.mock_clock(100)
        http = self.mock_http([json_response({"access_token": "tok-ABCDEFGH", "expires_in": 3600}),
                               json_response({"devices": []}), json_response({"devices": []})])
        self.ts.list_devices()
        clock.now += 100
        self.ts.list_devices()
        self.assertEqual([c["full_url"] for c in http.calls],
                         [BASE + "/oauth/token", BASE + "/tailnet/-/devices", BASE + "/tailnet/-/devices"])
        self.assertIn("client_secret=tskey-client-cid-SECRETSECRET", http.calls[0]["body"])
        self.assertNotIn("authorization", {k.lower() for k in http.calls[0]["headers"]})
        self.assertEqual(http.calls[1]["headers"]["Authorization"], "Bearer tok-ABCDEFGH")

    def test_token_refreshed_after_expiry(self):
        clock = self.mock_clock(0)
        http = self.mock_http([json_response({"access_token": "tok-ONE00000", "expires_in": 120}),
                               json_response({"devices": []}),
                               json_response({"access_token": "tok-TWO00000", "expires_in": 120}),
                               json_response({"devices": []})])
        self.ts.list_devices()
        clock.now += 200
        self.ts.list_devices()
        self.assertEqual(http.calls[3]["headers"]["Authorization"], "Bearer tok-TWO00000")

    def test_missing_access_token_raises(self):
        self.mock_http([json_response({"token_type": "bearer"})])
        with self.assertRaises(TailscaleError):
            self.ts.list_devices()

    def test_oauth_error_redacts_secret(self):
        self.mock_http([http_error(401, {"message": "bad client tskey-client-cid-SECRETSECRET"})])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.list_devices()
        self.assertNotIn("SECRETSECRET", str(caught.exception))

    def test_401_drops_cached_token(self):
        self.mock_clock(0)
        http = self.mock_http([json_response({"access_token": "tok-ONE00000", "expires_in": 3600}),
                               http_error(401, {"message": "expired"}),
                               json_response({"access_token": "tok-TWO00000", "expires_in": 3600}),
                               json_response({"devices": []})])
        with self.assertRaises(TailscaleError):
            self.ts.list_devices()
        self.ts.list_devices()
        self.assertEqual(http.calls[3]["headers"]["Authorization"], "Bearer tok-TWO00000")

    def test_oauth_requires_tags_for_keys(self):
        with self.assertRaises(ValueError):
            self.ts.create_auth_key()


class DeviceTests(ClientTestCase):
    def test_list_devices(self):
        http = self.mock_http([json_response(load_fixture("devices.json"))])
        self.assertEqual(len(self.ts.list_devices()), 4)
        self.assert_call(http.calls[0], "GET", "/tailnet/-/devices")

    def test_list_devices_bad_shape(self):
        for body in ({}, {"devices": {}}, {"devices": [1]}, []):
            with self.subTest(body=body):
                self.mock_http([json_response(body)])
                with self.assertRaises(TailscaleError):
                    self.ts.list_devices()

    def test_find_device_exact(self):
        self.mock_http([json_response(load_fixture("devices.json"))])
        self.assertEqual(self.ts.find_device("LAPTOP")["id"], "1000000000000001")

    def test_find_device_prefers_exact_over_suffixed(self):
        self.mock_http([json_response(load_fixture("devices.json"))])
        self.assertEqual(self.ts.find_device("llm-examplepod0001")["hostname"], "llm-examplepod0001")

    def test_find_device_suffixed_duplicate_matches(self):
        data = load_fixture("devices.json")
        data["devices"] = [d for d in data["devices"] if d["hostname"] != "llm-examplepod0001"]
        self.mock_http([json_response(data)])
        self.assertEqual(self.ts.find_device("llm-examplepod0001")["hostname"], "llm-examplepod0001-1")

    def test_find_device_created_after(self):
        self.mock_http([json_response(load_fixture("devices.json"))] * 2)
        self.assertIsNotNone(self.ts.find_device("llm-examplepod0001", created_after="2026-12-01T20:00:00Z"))
        self.assertIsNone(self.ts.find_device("llm-examplepod0001", created_after="2026-12-01T21:00:00Z"))

    def test_find_device_created_after_datetime(self):
        self.mock_http([json_response(load_fixture("devices.json"))])
        after = datetime(2026, 12, 1, 20, 0, tzinfo=timezone.utc)
        self.assertEqual(self.ts.find_device("llm-examplepod0001", created_after=after)["id"], "1000000000000002")

    def test_find_device_bad_created_after(self):
        with self.assertRaises(ValueError):
            self.ts.find_device("x", created_after="yesterday")

    def test_find_device_tag_filter(self):
        self.mock_http([json_response(load_fixture("devices.json"))] * 2)
        self.assertIsNone(self.ts.find_device("laptop", tag="tag:llm-starter"))
        self.assertIsNotNone(self.ts.find_device("llm-examplepod0001", tag="tag:llm-starter"))

    def test_find_device_missing(self):
        self.mock_http([json_response(load_fixture("devices.json"))])
        self.assertIsNone(self.ts.find_device("nope"))

    def test_find_device_requires_hostname(self):
        with self.assertRaises(ValueError):
            self.ts.find_device("")

    def test_get_device_and_404(self):
        device = load_fixture("devices.json")["devices"][0]
        http = self.mock_http([json_response(device), http_error(404, {"message": "no manageable device matching this ID found"})])
        self.assertEqual(self.ts.get_device("1000000000000001")["hostname"], "laptop")
        self.assertIsNone(self.ts.get_device("nope"))
        self.assert_call(http.calls[0], "GET", "/device/1000000000000001")

    def test_get_device_other_error_raises(self):
        self.mock_http([http_error(403, {"message": "forbidden"})])
        with self.assertRaises(TailscaleError):
            self.ts.get_device("x")

    def test_device_id_is_url_quoted(self):
        http = self.mock_http([http_error(404, {"message": "no"})])
        self.ts.get_device("a/b")
        self.assert_call(http.calls[0], "GET", "/device/a%2Fb")

    def test_delete_device(self):
        http = self.mock_http([(200, b""), http_error(404, {"message": "gone"})])
        self.assertEqual(self.ts.delete_device("1"), 200)
        self.assertEqual(self.ts.delete_device("1"), 404)
        self.assert_call(http.calls[0], "DELETE", "/device/1")

    def test_delete_device_error(self):
        self.mock_http([http_error(500, "boom")])
        with self.assertRaises(TailscaleError):
            self.ts.delete_device("1")


class HelperTests(unittest.TestCase):
    def test_device_ip_v4_and_v6(self):
        device = load_fixture("devices.json")["devices"][1]
        self.assertEqual(tailscalekit.device_ip(device), "100.64.0.2")
        self.assertTrue(tailscalekit.device_ip(device, 6).startswith("fd7a:"))

    def test_device_ip_missing(self):
        for device in (None, {}, {"addresses": "x"}, {"addresses": []}, {"addresses": [1]}):
            with self.subTest(device=device):
                self.assertIsNone(tailscalekit.device_ip(device))

    def test_public_device_hides_keys(self):
        device = load_fixture("devices.json")["devices"][0]
        public = tailscalekit.public_device(device)
        for field in ("machineKey", "nodeKey", "tailnetLockKey"):
            self.assertNotIn(field, public)
        self.assertIn(field, device)

    def test_redact_patterns(self):
        text = "a tskey-auth-kX-123456789 b tskey-api-k-abc c tskey-client-q-zzz"
        self.assertEqual(tailscalekit.redact(text), "a [REDACTED] b [REDACTED] c [REDACTED]")
        self.assertEqual(tailscalekit.redact("tok-12345678 x", "tok-12345678"), "[REDACTED] x")
        self.assertEqual(tailscalekit.redact("short k", "k"), "short k")

    def test_policy_allows_all(self):
        self.assertTrue(tailscalekit.policy_allows_all(load_fixture("policy_default.json")))
        self.assertFalse(tailscalekit.policy_allows_all(load_fixture("policy_restricted.json")))
        self.assertTrue(tailscalekit.policy_allows_all({"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}))
        self.assertFalse(tailscalekit.policy_allows_all(None))
        self.assertFalse(tailscalekit.policy_allows_all({"acls": [{"action": "accept", "src": ["*"], "dst": ["tag:x:22"]}]}))


class AuthKeyTests(ClientTestCase):
    def test_defaults_are_safe(self):
        http = self.mock_http([json_response(load_fixture("key_created.json"))])
        key = self.ts.create_auth_key()
        self.assertTrue(key["key"].startswith("tskey-auth-"))
        body = http.calls[0]["body"]
        self.assertEqual(body["capabilities"]["devices"]["create"],
                         {"reusable": False, "ephemeral": True, "preauthorized": True})
        self.assertEqual(body["expirySeconds"], 900)
        self.assert_call(http.calls[0], "POST", "/tailnet/-/keys")

    def test_tags_and_options(self):
        http = self.mock_http([json_response(load_fixture("key_created.json"))])
        self.ts.create_auth_key(tags=["tag:llm-starter"], ephemeral=False, expiry_seconds=600, description="llm")
        create = http.calls[0]["body"]["capabilities"]["devices"]["create"]
        self.assertEqual(create["tags"], ["tag:llm-starter"])
        self.assertFalse(create["ephemeral"])
        self.assertEqual(http.calls[0]["body"]["description"], "llm")

    def test_bad_tags(self):
        for tags in (["llm"], ["tag:"], [1]):
            with self.subTest(tags=tags), self.assertRaises(ValueError):
                self.ts.create_auth_key(tags=tags)

    def test_bad_expiry(self):
        for value in (0, -5, 90 * 24 * 3600 + 1, 1.5, True, "60"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.ts.create_auth_key(expiry_seconds=value)  # type: ignore[arg-type]

    def test_bad_flags(self):
        with self.assertRaises(TypeError):
            self.ts.create_auth_key(reusable="no")  # type: ignore[arg-type]

    def test_long_description_rejected(self):
        with self.assertRaises(ValueError):
            self.ts.create_auth_key(description="x" * 51)

    def test_response_without_key_raises_without_leaking(self):
        self.mock_http([json_response({"id": "k1", "key": "not-a-key"})])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.create_auth_key()
        self.assertNotIn("not-a-key", str(caught.exception))

    def test_tag_not_owned_error_is_clear(self):
        self.mock_http([http_error(400, {"message": "requested tags [tag:llm-starter] are invalid or not permitted"})])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.create_auth_key(tags=["tag:llm-starter"])
        self.assertEqual(caught.exception.status, 400)
        self.assertIn("not permitted", str(caught.exception))

    def test_list_keys(self):
        self.mock_http([json_response(load_fixture("keys.json"))])
        self.assertEqual(len(self.ts.list_keys()), 2)

    def test_list_keys_bad_shape(self):
        self.mock_http([json_response({"keys": None})])
        with self.assertRaises(TailscaleError):
            self.ts.list_keys()

    def test_get_key_strips_value(self):
        self.mock_http([json_response(load_fixture("key_created.json"))])
        self.assertNotIn("key", self.ts.get_key("kExample0001CNTRL"))

    def test_get_key_404(self):
        self.mock_http([http_error(404, {"message": "not found"})])
        self.assertIsNone(self.ts.get_key("k"))

    def test_revoke_key_statuses(self):
        http = self.mock_http([(200, b""), (200, b""), http_error(404, {"message": "x"})])
        self.assertEqual(self.ts.revoke_key("k1"), 200)
        self.assertEqual(self.ts.revoke_key("k1"), 200)       # live: a second DELETE is also 200
        self.assertEqual(self.ts.revoke_key("k1"), 404)
        self.assert_call(http.calls[0], "DELETE", "/tailnet/-/keys/k1")

    def test_key_revoked_uses_invalid_flag_not_status(self):
        self.mock_http([json_response(load_fixture("key_revoked.json")),
                        json_response(load_fixture("key_active.json")),
                        http_error(404, {"message": "x"})])
        self.assertTrue(self.ts.key_revoked("k"))
        self.assertFalse(self.ts.key_revoked("k"))
        self.assertTrue(self.ts.key_revoked("k"))

    def test_policy(self):
        http = self.mock_http([json_response(load_fixture("policy_default.json"))])
        self.assertTrue(tailscalekit.policy_allows_all(self.ts.get_policy()))
        self.assert_call(http.calls[0], "GET", "/tailnet/-/acl")
        self.assertEqual({k.lower(): v for k, v in http.calls[0]["headers"].items()}["accept"], "application/json")


class WaitOnlineTests(ClientTestCase):
    def devices(self, connected: bool) -> tuple[int, bytes]:
        data = load_fixture("devices.json")
        data["devices"][1]["connectedToControl"] = connected
        return json_response(data)

    def test_returns_when_connected(self):
        clock = self.mock_clock()
        self.mock_http([json_response({"devices": []}), self.devices(False), self.devices(True)])
        device = self.ts.wait_online("llm-examplepod0001", timeout=60, poll=5)
        self.assertEqual(device["id"], "1000000000000002")
        self.assertEqual(clock.sleeps, [5, 5])

    def test_tolerates_transient_errors(self):
        self.mock_clock()
        self.mock_http([http_error(503, "busy"), urllib.error.URLError("x"), http_error(429, "slow"), self.devices(True)])
        self.assertIsNotNone(self.ts.wait_online("llm-examplepod0001", timeout=60, poll=5))

    def test_fatal_error_propagates(self):
        self.mock_clock()
        self.mock_http([http_error(403, {"message": "insufficient scope"})])
        with self.assertRaises(TailscaleError) as caught:
            self.ts.wait_online("x", timeout=60)
        self.assertNotIsInstance(caught.exception, TailscaleTimeoutError)

    def test_times_out(self):
        clock = self.mock_clock()
        self.mock_http([self.devices(False)] * 3)
        with self.assertRaises(TailscaleTimeoutError) as caught:
            self.ts.wait_online("llm-examplepod0001", timeout=10, poll=5)
        self.assertIsNone(caught.exception.status)
        self.assertIn("not connected", str(caught.exception))
        self.assertEqual(sum(clock.sleeps), 10)

    def test_last_sleep_is_clamped(self):
        clock = self.mock_clock()
        self.mock_http([json_response({"devices": []})] * 3)
        with self.assertRaises(TailscaleTimeoutError):
            self.ts.wait_online("x", timeout=7, poll=5)
        self.assertEqual(clock.sleeps, [5, 2])

    def test_bad_args(self):
        for kwargs in ({"timeout": 0}, {"poll": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.ts.wait_online("x", **kwargs)


if __name__ == "__main__":
    unittest.main()
