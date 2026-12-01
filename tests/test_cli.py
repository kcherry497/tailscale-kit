from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tailscalekit import __version__, cli  # noqa: E402
import helpers  # noqa: E402
from helpers import http_error, json_response, load_fixture  # noqa: E402

KEY = "tskey-api-kExampleCNTRL-SECRETSECRETSECRETSECRET"


class CliTests(helpers.OfflineTestCase):
    def setUp(self):
        super().setUp()
        env = patch.dict(os.environ, {"TS_API_KEY": KEY}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def invoke(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_version_flag_and_command(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(self.invoke(["--version"]), (0, f"tailscalekit {__version__}\n", ""))
            self.assertEqual(self.invoke(["version"]), (0, f"tailscalekit {__version__}\n", ""))

    def test_paths_need_no_key(self):
        with patch.dict(os.environ, {}, clear=True):
            code, out, _ = self.invoke(["bash-lib"])
            self.assertEqual(code, 0)
            self.assertTrue(out.strip().endswith("tailscalekit/lib/tailscale.sh"))
            self.assertTrue(os.path.isfile(out.strip()))
            code, out, _ = self.invoke(["pod-bootstrap"])
            self.assertTrue(out.strip().endswith("tailscalekit/pod/bootstrap.sh"))
            self.assertTrue(os.access(out.strip(), os.X_OK))

    def test_missing_credentials_exit_1(self):
        with patch.dict(os.environ, {}, clear=True):
            code, out, err = self.invoke(["devices"])
        self.assertEqual((code, out), (1, ""))
        self.assertTrue(err.startswith("tailscalekit: no Tailscale credential"))

    def test_usage_error_exit_2(self):
        code, _, err = self.invoke(["bogus"])
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("tailscalekit: "))

    def test_devices_hides_node_keys(self):
        self.mock_http([json_response(load_fixture("devices.json"))])
        code, out, _ = self.invoke(["devices"])
        self.assertEqual(code, 0)
        devices = json.loads(out)
        self.assertEqual(len(devices), 4)
        self.assertNotIn("nodeKey", devices[0])
        self.assertNotIn("nodekey:", out)

    def test_devices_all_fields(self):
        self.mock_http([json_response(load_fixture("devices.json"))])
        _, out, _ = self.invoke(["devices", "--all-fields"])
        self.assertIn("nodeKey", json.loads(out)[0])

    def test_device_found_and_missing(self):
        self.mock_http([json_response(load_fixture("devices.json")),
                        json_response(load_fixture("devices.json")),
                        http_error(404, {"message": "no manageable device matching this ID found"})])
        code, out, _ = self.invoke(["device", "laptop"])
        self.assertEqual((code, json.loads(out)["hostname"]), (0, "laptop"))
        code, out, _ = self.invoke(["device", "nope"])
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out), {"detail": "device not found"})

    def test_ip(self):
        self.mock_http([json_response(load_fixture("devices.json")), json_response(load_fixture("devices.json"))])
        self.assertEqual(self.invoke(["ip", "llm-examplepod0001"]), (0, "100.64.0.2\n", ""))
        code, out, _ = self.invoke(["ip", "laptop", "--ipv6"])
        self.assertTrue(out.startswith("fd7a:"))

    def test_ip_missing_exit_3(self):
        self.mock_http([json_response({"devices": []}), http_error(404, {"message": "x"})])
        self.assertEqual(self.invoke(["ip", "ghost"]), (3, "", ""))

    def test_authkey_prints_only_the_key(self):
        http = self.mock_http([json_response(load_fixture("key_created.json"))])
        code, out, err = self.invoke(["authkey", "--tag", "tag:llm-starter", "--expiry", "600", "--no-ephemeral"])
        self.assertEqual(code, 0)
        self.assertEqual(out, load_fixture("key_created.json")["key"] + "\n")
        create = http.calls[0]["body"]["capabilities"]["devices"]["create"]
        self.assertEqual(create, {"reusable": False, "ephemeral": False, "preauthorized": True,
                                  "tags": ["tag:llm-starter"]})
        self.assertEqual(http.calls[0]["body"]["expirySeconds"], 600)

    def test_authkey_json(self):
        self.mock_http([json_response(load_fixture("key_created.json"))])
        _, out, _ = self.invoke(["authkey", "--json"])
        data = json.loads(out)
        self.assertEqual(set(data), {"id", "key", "expires"})

    def test_authkey_bad_tag_exit_1(self):
        code, out, err = self.invoke(["authkey", "--tag", "llm"])
        self.assertEqual((code, out), (1, ""))
        self.assertIn("tag:name", err)

    def test_keys_never_include_values(self):
        listing = load_fixture("keys.json")
        listing["keys"][1]["key"] = "tskey-auth-LEAKED0000000000"
        self.mock_http([json_response(listing)])
        _, out, _ = self.invoke(["keys"])
        self.assertNotIn("tskey-auth-LEAKED", out)

    def test_revoke_verifies(self):
        self.mock_http([(200, b""), json_response(load_fixture("key_revoked.json"))])
        self.assertEqual(self.invoke(["revoke", "kExample0001CNTRL"]), (0, "200\n", ""))

    def test_revoke_still_valid_is_error(self):
        self.mock_http([(200, b""), json_response(load_fixture("key_active.json"))])
        code, out, err = self.invoke(["revoke", "k"])
        self.assertEqual((code, out), (1, "200\n"))
        self.assertIn("still valid", err)

    def test_revoke_missing(self):
        self.mock_http([http_error(404, {"message": "x"})])
        self.assertEqual(self.invoke(["revoke", "k"]), (0, "404\n", ""))

    def test_delete(self):
        http = self.mock_http([json_response(load_fixture("devices.json")), (200, b"")])
        self.assertEqual(self.invoke(["delete", "llm-examplepod0001"]), (0, "200\n", ""))
        self.assertEqual(http.calls[1]["full_url"], "https://api.tailscale.com/api/v2/device/1000000000000002")

    def test_delete_missing_exit_3(self):
        self.mock_http([json_response({"devices": []}), http_error(404, {"message": "x"})])
        self.assertEqual(self.invoke(["delete", "ghost"]), (3, "404\n", ""))

    def test_wait_online_prints_ip(self):
        self.mock_http([json_response(load_fixture("devices.json"))])
        self.assertEqual(self.invoke(["wait-online", "llm-examplepod0001", "--timeout", "5"]), (0, "100.64.0.2\n", ""))

    def test_wait_online_json(self):
        self.mock_http([json_response(load_fixture("devices.json"))])
        _, out, _ = self.invoke(["wait-online", "llm-examplepod0001", "--json"])
        self.assertEqual(json.loads(out)["hostname"], "llm-examplepod0001")
        self.assertNotIn("nodeKey", json.loads(out))

    def test_wait_online_timeout_exit_3(self):
        self.mock_clock()
        self.mock_http([json_response({"devices": []})] * 3)
        code, out, err = self.invoke(["wait-online", "ghost", "--timeout", "10"])
        self.assertEqual((code, out), (3, ""))
        self.assertIn("not online", err)

    def test_wait_online_bad_timeout_exit_2(self):
        for value in ("0", "-1", "abc"):
            with self.subTest(value=value):
                self.assertEqual(self.invoke(["wait-online", "x", "--timeout", value])[0], 2)

    def test_policy_check(self):
        self.mock_http([json_response(load_fixture("policy_default.json")),
                        json_response(load_fixture("policy_restricted.json"))])
        self.assertEqual(self.invoke(["policy-check"]), (0, "default-allow\n", ""))
        self.assertEqual(self.invoke(["policy-check"]), (0, "restricted\n", ""))

    def test_errors_redact_api_key(self):
        self.mock_http([http_error(401, {"message": "bad token " + KEY})])
        code, _, err = self.invoke(["devices"])
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET", err)

    def test_keyboard_interrupt_130(self):
        def interrupted(args):
            raise KeyboardInterrupt
        with patch.dict(cli._COMMANDS, {"devices": interrupted}):
            self.assertEqual(self.invoke(["devices"])[0], 130)


if __name__ == "__main__":
    unittest.main()
