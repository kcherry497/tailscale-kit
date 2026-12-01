from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

VERSION = re.search(r'__version__ = "([^"]+)"', (Path(__file__).resolve().parents[1] / "tailscalekit" / "__init__.py").read_text()).group(1)
import unittest


REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
INSTALL = REPO / "install.sh"


class InstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        configured = os.environ.get("TAILSCALEKIT_TEST_BASHES")
        if configured is None:
            bash = shutil.which("bash")
            if bash is None:
                raise unittest.SkipTest("bash is missing")
            cls.bashes = [bash]
        else:
            cls.bashes = configured.split(":")
            for bash in cls.bashes:
                if not Path(bash).is_absolute():
                    raise RuntimeError("TAILSCALEKIT_TEST_BASHES requires an absolute path: " + bash)
                if not Path(bash).is_file() or not os.access(bash, os.X_OK):
                    raise RuntimeError("bash is not an executable file: " + bash)

    def workspace(self, bash: str) -> None:
        self.bash = bash
        temporary = tempfile.TemporaryDirectory(prefix="tailscalekit-install-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()  # macOS: /var -> /private/var
        self.home = self.root / "home"
        self.home.mkdir()
        self.bin = self.root / "bin"
        self.userbase = self.root / "userbase"
        # No inherited Python, shell startup, credential, or real-home settings.
        self.env = {
            "HOME": str(self.home),
            "PATH": os.pathsep.join((
                str(Path(self.bash).parent),
                str(Path(shutil.which("python3") or sys.executable).parent),
                os.defpath,
            )),
            "TAILSCALEKIT_BIN": str(self.bin),
            "PYTHONUSERBASE": str(self.userbase),
            "PYTHONDONTWRITEBYTECODE": "1",
            "LC_ALL": "C",
        }

    def run_command(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            args, cwd="/", env=self.env, capture_output=True, text=True, timeout=120
        )

    def make_venv(self, name: str = "venv") -> Path:
        directory = self.root / name
        result = self.run_command(sys.executable, "-m", "venv", "--without-pip", str(directory))
        if result.returncode:
            self.skipTest("venv creation failed: " + result.stderr)
        return directory / "bin" / "python"

    def install(self, python: Path) -> subprocess.CompletedProcess:
        result = self.run_command(self.bash, str(INSTALL), str(python))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def pth_for(self, python: Path) -> Path:
        result = self.run_command(
            str(python), "-c", 'import sysconfig; print(sysconfig.get_path("purelib"))'
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        directory = Path(result.stdout.strip())
        self.assertTrue(directory.is_relative_to(self.root))
        return directory / "tailscalekit.pth"

    def test_venv_install(self) -> None:
        for bash in self.bashes:
            with self.subTest(bash=bash):
                self.workspace(bash)
                python = self.make_venv()
                result = self.install(python)
                self.assertEqual(self.pth_for(python).read_bytes(), (str(REPO) + "\n").encode())
                launcher = self.bin / "tailscalekit"
                self.assertTrue(launcher.is_file())
                self.assertTrue(os.access(launcher, os.X_OK))
                self.assertEqual(launcher.stat().st_mode & 0o777, 0o755)
                content = launcher.read_text()
                self.assertTrue(content.startswith("#!/bin/sh\n"))
                self.assertIn(str(REPO), content)
                self.assertIn(str(python), content)
                version = self.run_command(str(launcher), "version")
                self.assertEqual(version.returncode, 0, version.stderr)
                self.assertEqual(version.stdout, f"tailscalekit {VERSION}\n")
                self.assertNotIn("WARNING", result.stderr)
                self.assertEqual(sum(line.startswith("tailscalekit: ") for line in result.stdout.splitlines()), 1)
                self.assertIn(str(launcher), result.stdout)
                self.assertIn("PATH", result.stdout)

    def test_second_install_is_idempotent(self) -> None:
        for bash in self.bashes:
            with self.subTest(bash=bash):
                self.workspace(bash)
                python = self.make_venv()
                self.install(python)
                pth = self.pth_for(python)
                launcher = self.bin / "tailscalekit"
                before = (pth.read_bytes(), launcher.read_bytes())
                self.install(python)
                self.assertEqual((pth.read_bytes(), launcher.read_bytes()), before)

    def test_externally_managed_system_uses_temporary_user_site(self) -> None:
        for bash in self.bashes:
            with self.subTest(bash=bash):
                self.workspace(bash)
                python = shutil.which("python3", path=self.env["PATH"])
                if python is None:
                    self.skipTest("system python3 is unavailable")
                probe = self.run_command(python, "-c", "import json, os, site, sys, sysconfig; "
                    "print(json.dumps([sys.prefix == sys.base_prefix and "
                    "os.path.isfile(os.path.join(sysconfig.get_path('stdlib'), 'EXTERNALLY-MANAGED')), "
                    "site.getusersitepackages()]))")
                self.assertEqual(probe.returncode, 0, probe.stderr)
                managed, user_site = json.loads(probe.stdout)
                if not managed:
                    self.skipTest("system python3 is not PEP 668 externally managed")
                directory = Path(user_site)
                self.assertTrue(directory.is_relative_to(self.userbase))
                self.install(Path(python))
                self.assertEqual((directory / "tailscalekit.pth").read_bytes(), (str(REPO) + "\n").encode())

    def test_missing_interpreter(self) -> None:
        for bash in self.bashes:
            with self.subTest(bash=bash):
                self.workspace(bash)
                result = self.run_command(self.bash, str(INSTALL), str(self.root / "missing-python"))
                self.assertEqual(result.returncode, 1)
                self.assertIn("install.sh:", result.stderr)
                self.assertFalse(self.bin.exists())

    def test_bash_syntax(self) -> None:
        for bash in self.bashes:
            with self.subTest(bash=bash):
                self.workspace(bash)
                result = self.run_command(self.bash, "-n", str(INSTALL))
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_no_forbidden_constructs(self) -> None:
        source = INSTALL.read_text()
        forbidden = (
            r"declare\s+-A", r"\bmapfile\b", r"\breadarray\b", r",,\}",
            r"\^\^\}", r"local\s+-n", r"\|&", r"declare\s+-g",
            r"readlink\s+-f", r"\brealpath\b", r"\$\{\w+\[@\]\}",
        )
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, source))
        mode = INSTALL.stat().st_mode
        # git tracks only the exec bit; group-write depends on the checkout umask
        self.assertEqual(mode & 0o111, 0o111, "install.sh must be executable")
        self.assertEqual(mode & 0o002, 0, "install.sh must not be world-writable")

    def test_help(self) -> None:
        for bash in self.bashes:
            with self.subTest(bash=bash):
                self.workspace(bash)
                for option in ("-h", "--help"):
                    with self.subTest(option=option):
                        result = self.run_command(self.bash, str(INSTALL), option)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("Usage:", result.stdout)
                        self.assertFalse(self.bin.exists())

    def test_launcher_quotes_paths_and_preserves_pythonpath(self) -> None:
        for bash in self.bashes:
            with self.subTest(bash=bash):
                self.workspace(bash)
                python = self.make_venv("venv with ' apostrophe")
                # Copy only the installer: PYTHONPATH must make this repo importable.
                repo = self.root / "repo with ' apostrophe"
                repo.mkdir()
                shutil.copy2(INSTALL, repo / "install.sh")
                result = self.run_command(self.bash, str(repo / "install.sh"), str(python))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("WARNING", result.stderr)
                self.env["PYTHONPATH"] = str(REPO)
                launcher = self.bin / "tailscalekit"
                content = launcher.read_text()
                lines = content.splitlines()
                self.assertEqual(
                    shlex.split(lines[1]),
                    ["PYTHONPATH=" + str(repo) + "${PYTHONPATH:+:$PYTHONPATH}"],
                )
                self.assertEqual(shlex.split(lines[3])[1], str(python))
                version = self.run_command(str(launcher), "version")
                self.assertEqual(version.returncode, 0, version.stderr)
                self.assertEqual(version.stdout, f"tailscalekit {VERSION}\n")


if __name__ == "__main__":
    unittest.main()
