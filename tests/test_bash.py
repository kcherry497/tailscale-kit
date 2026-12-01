"""Shell tests for the Bash library and the pod bootstrap, using stub binaries.

Set RUNPODKIT-style TAILSCALEKIT_TEST_BASHES=/abs/bash3.2:/bin/bash to run every case under
several Bash builds; otherwise `bash` from PATH is used.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIB = REPO / "tailscalekit" / "lib" / "tailscale.sh"
POD = REPO / "tailscalekit" / "pod" / "bootstrap.sh"
FAKE_KEY = "tskey-auth-kFAKE0000CNTRL-NEVERPRINTNEVERPRINT"


def _bashes() -> list[str]:
    configured = os.environ.get("TAILSCALEKIT_TEST_BASHES", "")
    if configured:
        paths = [p for p in configured.split(":") if p]
        for path in paths:
            if not os.path.isabs(path) or not os.access(path, os.X_OK):
                raise RuntimeError(f"TAILSCALEKIT_TEST_BASHES entry is not an absolute executable: {path}")
        return paths
    found = shutil.which("bash")
    return [found] if found else []


BASHES = _bashes()


def _write_exec(path: Path, body: str) -> None:
    path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@unittest.skipUnless(BASHES, "no bash available")
class BashLibTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="tskit-bash-"))
        self.addCleanup(shutil.rmtree, self.dir)
        self.log = self.dir / "calls.log"
        # Stub CLI: records argv and which credential env vars it saw (names only, not values).
        _write_exec(self.dir / "stubcli", f"""
            #!/bin/sh
            {{ printf 'ARGV:%s\\n' "$*"; env | sed -n 's/^\\(TS_[A-Z_]*\\)=.*/ENV:\\1/p' | sort; }} >> "{self.log}"
            case "$1" in
              ip) [ "$2" = ghost ] && exit 3; echo 100.64.0.2 ;;
              delete) [ "$2" = ghost ] && {{ echo 404; exit 3; }}; echo 200 ;;
              wait-online) [ "$2" = slow ] && exit 3; echo 100.64.0.2 ;;
              authkey) echo "{FAKE_KEY}" ;;
              revoke) echo 200 ;;
              broken) exit 1 ;;
            esac
        """)

    def run_lib(self, bash: str, script: str, env: dict | None = None):
        full_env = {"PATH": os.environ["PATH"], "TAILSCALEKIT_CLI": str(self.dir / "stubcli")}
        full_env.update(env or {})
        return subprocess.run([bash, "-c", f'set -uo pipefail; . "{LIB}"; {script}'],
                              capture_output=True, text=True, env=full_env, timeout=30)

    def calls(self) -> str:
        return self.log.read_text() if self.log.exists() else ""

    def test_ip_found_and_missing(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                self.assertEqual(self.run_lib(bash, "ts_ip llm-x").stdout, "100.64.0.2\n")
                self.assertEqual(self.run_lib(bash, "ts_ip ghost; echo rc=$?").stdout, "rc=1\n")

    def test_missing_args_return_2(self):
        for bash in BASHES:
            for fn in ("ts_ip", "ts_wait_online", "ts_delete", "ts_revoke"):
                with self.subTest(bash=bash, fn=fn):
                    result = self.run_lib(bash, f"{fn}; echo rc=$?")
                    self.assertEqual(result.stdout, "rc=2\n")
                    self.assertIn(f"{fn}:", result.stderr)

    def test_delete_missing_is_success(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                self.assertEqual(self.run_lib(bash, "ts_delete ghost; echo rc=$?").stdout, "404\nrc=0\n")

    def test_wait_online_default_timeout_and_failure(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                self.assertEqual(self.run_lib(bash, "ts_wait_online llm-x").stdout, "100.64.0.2\n")
                self.assertIn("ARGV:wait-online llm-x --timeout 240", self.calls())
                self.assertEqual(self.run_lib(bash, "ts_wait_online slow 5; echo rc=$?").stdout, "rc=1\n")

    def test_credentials_go_via_env_not_argv(self):
        env = {"TS_API_KEY": "tskey-api-SECRETVALUE0000", "TS_TAILNET": "example.com"}
        for bash in BASHES:
            with self.subTest(bash=bash):
                self.log.unlink(missing_ok=True)
                result = self.run_lib(bash, "ts_authkey --tag tag:llm-starter", env)
                self.assertEqual(result.stdout, FAKE_KEY + "\n")
                calls = self.calls()
                self.assertIn("ENV:TS_API_KEY", calls)
                self.assertIn("ENV:TS_TAILNET", calls)
                self.assertNotIn("SECRETVALUE", calls)

    def test_unexported_vars_are_forwarded_but_not_leaked_to_caller(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                self.log.unlink(missing_ok=True)
                result = subprocess.run(
                    [bash, "-c", f'TS_API_KEY=tskey-api-UNEXPORTED00; . "{LIB}"; ts_ip llm-x >/dev/null; '
                                 'env | grep -c "^TS_API_KEY=" || true'],
                    capture_output=True, text=True, timeout=30,
                    env={"PATH": os.environ["PATH"], "TAILSCALEKIT_CLI": str(self.dir / "stubcli")})
                self.assertIn("ENV:TS_API_KEY", self.calls())
                self.assertEqual(result.stdout.strip(), "0")    # still not exported in the caller

    def test_sourcing_keeps_shell_options(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                result = subprocess.run([bash, "-c", f'set -u; o1=$(set +o); . "{LIB}"; o2=$(set +o); '
                                                     '[ "$o1" = "$o2" ] && echo same'],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.stdout, "same\n")


@unittest.skipUnless(BASHES, "no bash available")
class PodBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="tskit-pod-"))
        self.addCleanup(shutil.rmtree, self.dir)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.state = self.dir / "state"
        self.record = self.dir / "record.log"
        # tailscaled stub: exits quickly (the bootstrap backgrounds it).
        _write_exec(self.bin / "tailscaled", "#!/bin/sh\nexit 0\n")
        # tailscale stub: behaviour driven by files in the temp dir.
        _write_exec(self.bin / "tailscale", f"""
            #!/bin/sh
            D="{self.dir}"
            for a in "$@"; do case "$a" in --socket=*) touch "${{a#--socket=}}" 2>/dev/null ;; esac; done
            shift  # drop --socket=...
            case "$1" in
              version) echo 1.104.7 ;;
              status)
                if [ "${{2:-}}" = --json ]; then
                  if [ -e "$D/running" ]; then echo '{{"BackendState":"Running"}}'; else echo '{{"BackendState":"NeedsLogin"}}'; fi
                else
                  [ -e "$D/daemon" ] || exit 1
                fi ;;
              up)
                printf 'UP:%s\\n' "$*" >> "{self.record}"
                for a in "$@"; do case "$a" in
                  --auth-key=file:*) f="${{a#--auth-key=file:}}"; printf 'KEYFILE_MODE:%s\\n' "$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")" >> "{self.record}"
                                    cat "$f" > "$D/received_key" ;;
                esac; done
                [ -e "$D/fail_up" ] && exit 1
                touch "$D/running"; exit 0 ;;
              ip) echo 100.64.0.9 ;;
            esac
        """)

    def run_pod(self, bash: str, env: dict):
        full_env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "TS_STATE_DIR": str(self.state),
                    "TS_SOCKET": str(self.dir / "sock" / "tailscaled.sock")}
        full_env.update(env)
        return subprocess.run([bash, str(POD)], capture_output=True, text=True, env=full_env, timeout=60)

    def test_joins_with_key_via_file_never_argv_or_output(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                for f in ("running", "received_key"):
                    (self.dir / f).unlink(missing_ok=True)
                self.record.unlink(missing_ok=True)
                result = self.run_pod(bash, {"TS_AUTHKEY": FAKE_KEY, "TS_HOSTNAME": "llm-test"})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("TAILSCALEKIT TAILNET_UP ip=100.64.0.9 hostname=llm-test", result.stdout)
                record = self.record.read_text()
                self.assertIn("--hostname=llm-test", record)
                self.assertIn("--accept-dns=false", record)
                self.assertIn("--auth-key=file:", record)
                self.assertNotIn(FAKE_KEY, record)                       # not in argv
                self.assertIn("KEYFILE_MODE:600", record)
                self.assertEqual((self.dir / "received_key").read_text(), FAKE_KEY)
                self.assertNotIn(FAKE_KEY, result.stdout + result.stderr)

    def test_key_file_is_removed(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                (self.dir / "running").unlink(missing_ok=True)
                self.record.unlink(missing_ok=True)
                self.run_pod(bash, {"TS_AUTHKEY": FAKE_KEY, "TS_HOSTNAME": "h"})
                path = [line.split("--auth-key=file:")[1].split()[0]
                        for line in self.record.read_text().splitlines() if "--auth-key=file:" in line][0]
                self.assertFalse(os.path.exists(path))

    def test_join_failure_is_reported_without_key(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                (self.dir / "running").unlink(missing_ok=True)
                (self.dir / "fail_up").touch()
                result = self.run_pod(bash, {"TS_AUTHKEY": FAKE_KEY})
                (self.dir / "fail_up").unlink()
                self.assertEqual(result.returncode, 1)
                self.assertIn("TAILSCALEKIT TAILNET_JOIN_FAILED", result.stdout)
                self.assertNotIn(FAKE_KEY, result.stdout + result.stderr)

    def test_saved_state_reconnects_without_key(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                (self.dir / "running").touch()      # backend already Running from saved state
                self.record.unlink(missing_ok=True)
                result = self.run_pod(bash, {})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("TAILNET_UP", result.stdout)
                self.assertFalse(self.record.exists())      # no `up` needed

    def test_no_key_and_no_state_fails_clearly(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                (self.dir / "running").unlink(missing_ok=True)
                (self.dir / "fail_up").touch()
                result = self.run_pod(bash, {})
                (self.dir / "fail_up").unlink()
                self.assertEqual(result.returncode, 1)
                self.assertIn("reason=no-key-and-no-saved-state", result.stdout)

    def test_hostname_defaults_to_runpod_pod_id(self):
        for bash in BASHES:
            with self.subTest(bash=bash):
                (self.dir / "running").unlink(missing_ok=True)
                self.record.unlink(missing_ok=True)
                result = self.run_pod(bash, {"TS_AUTHKEY": FAKE_KEY, "RUNPOD_POD_ID": "examplepod0001"})
                self.assertIn("hostname=examplepod0001", result.stdout)


if __name__ == "__main__":
    unittest.main()
