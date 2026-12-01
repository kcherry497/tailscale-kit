from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Optional

from . import Tailscale, TailscaleError, TailscaleTimeoutError, __version__, device_ip, public_device
from .client import policy_allows_all, redact

_LIB = Path(__file__).resolve().parent / "lib" / "tailscale.sh"
_POD = Path(__file__).resolve().parent / "pod" / "bootstrap.sh"


def _secrets() -> tuple:
    return (os.environ.get("TS_API_KEY"), os.environ.get("TS_OAUTH_CLIENT_SECRET"))


def _error(message: object) -> None:
    print("tailscalekit: " + " ".join(redact(str(message), *_secrets()).split()), file=sys.stderr)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        _error(message)
        raise SystemExit(2)


def _emit(obj: object) -> None:
    print(redact(json.dumps(obj, indent=2), *_secrets()))


def _lookup(ts: Tailscale, target: str) -> Optional[dict]:
    """A device by hostname, falling back to a device/node ID."""
    device = ts.find_device(target)
    if device is None and target.replace("-", "").isalnum():
        device = ts.get_device(target)
    return device


def _cmd_devices(args: argparse.Namespace) -> int:
    devices = Tailscale().list_devices()
    _emit(devices if args.all_fields else [public_device(d) for d in devices])
    return 0


def _cmd_device(args: argparse.Namespace) -> int:
    device = _lookup(Tailscale(), args.target)
    if device is None:
        _emit({"detail": "device not found"})
        return 3
    _emit(device if args.all_fields else public_device(device))
    return 0


def _cmd_ip(args: argparse.Namespace) -> int:
    device = _lookup(Tailscale(), args.target)
    address = device_ip(device, 6 if args.ipv6 else 4) if device else None
    if not address:
        return 3
    print(address)
    return 0


def _cmd_authkey(args: argparse.Namespace) -> int:
    key = Tailscale().create_auth_key(
        reusable=args.reusable, ephemeral=args.ephemeral, preauthorized=not args.no_preauthorized,
        tags=args.tag or None, expiry_seconds=args.expiry, description=args.description,
    )
    if args.json:
        # Deliberately unredacted: handing the key to a machine is the point of this command.
        print(json.dumps({"id": key["id"], "key": key["key"], "expires": key.get("expires")}, indent=2))
    else:
        print(key["key"])
    return 0


def _cmd_keys(args: argparse.Namespace) -> int:
    _emit(Tailscale().list_keys())
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    ts = Tailscale()
    status = ts.revoke_key(args.key_id)
    print(status)
    if status != 404 and not ts.key_revoked(args.key_id):
        _error(f"key {args.key_id} still valid after DELETE")
        return 1
    return 0


def _cmd_delete(args: argparse.Namespace) -> int:
    ts = Tailscale()
    device = _lookup(ts, args.target)
    if device is None:
        print(404)
        return 3
    print(ts.delete_device(str(device.get("id") or device.get("nodeId"))))
    return 0


def _cmd_wait_online(args: argparse.Namespace) -> int:
    try:
        device = Tailscale().wait_online(args.hostname, timeout=args.timeout,
                                         created_after=args.after, tag=args.tag)
    except TailscaleTimeoutError as error:
        _error(error)
        return 3
    if args.json:
        _emit(public_device(device))
    else:
        print(device_ip(device))
    return 0


def _cmd_policy_check(args: argparse.Namespace) -> int:
    allows_all = policy_allows_all(Tailscale().get_policy())
    print("default-allow" if allows_all else "restricted")
    return 0


def _cmd_bash_lib(args: argparse.Namespace) -> int:
    print(_LIB)
    return 0


def _cmd_pod_bootstrap(args: argparse.Namespace) -> int:
    print(_POD)
    return 0


def _cmd_version(args: argparse.Namespace) -> int:
    print(f"tailscalekit {__version__}")
    return 0


_COMMANDS = {
    "devices": _cmd_devices, "device": _cmd_device, "ip": _cmd_ip,
    "authkey": _cmd_authkey, "keys": _cmd_keys, "revoke": _cmd_revoke,
    "delete": _cmd_delete, "wait-online": _cmd_wait_online, "policy-check": _cmd_policy_check,
    "bash-lib": _cmd_bash_lib, "pod-bootstrap": _cmd_pod_bootstrap, "version": _cmd_version,
}

_HELP = {
    "devices": "list tailnet devices as JSON (node/machine keys hidden unless --all-fields)",
    "device": "print one device (by hostname or ID) as JSON; exit 3 if not found",
    "ip": "print a device's tailnet IP (by hostname or ID); exit 3 if not found",
    "authkey": "mint a device auth key and print it (single-use, ephemeral, pre-approved, 15 min by default)",
    "keys": "list the tailnet's keys as JSON (never their values)",
    "revoke": "revoke a key by ID, print the HTTP status, and verify it is invalid",
    "delete": "remove a device (by hostname or ID) and print the HTTP status",
    "wait-online": "wait for a device to connect and print its IP; exit 3 on timeout",
    "policy-check": "print default-allow or restricted for the tailnet policy",
    "bash-lib": "print the path to the Bash library",
    "pod-bootstrap": "print the path to the pod-side join script",
    "version": "print the tailscalekit version",
}


def _positive(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not 0 < value < float("inf"):
        raise argparse.ArgumentTypeError("must be greater than zero")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="tailscalekit",
        description=("Manage a tailnet using TS_API_KEY, or TS_OAUTH_CLIENT_ID + "
                     "TS_OAUTH_CLIENT_SECRET. Exit codes: 0 ok, 1 error, 2 usage, 3 not found / timeout."),
    )
    parser.add_argument("--version", action="version", version=f"tailscalekit {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in _COMMANDS:
        command = commands.add_parser(name, help=_HELP[name], description=_HELP[name])
        if name in {"device", "ip", "delete"}:
            command.add_argument("target", help="device hostname or ID")
        if name in {"devices", "device"}:
            command.add_argument("--all-fields", action="store_true",
                                 help="include node, machine and tailnet-lock keys")
        if name == "ip":
            command.add_argument("--ipv6", action="store_true", help="print the IPv6 address")
        if name == "revoke":
            command.add_argument("key_id", help="key ID (not the key itself)")
        if name == "authkey":
            command.add_argument("--tag", action="append", metavar="tag:NAME",
                                 help="tag for devices using this key; repeatable (required with OAuth)")
            command.add_argument("--reusable", action="store_true", help="allow more than one use")
            command.add_argument("--ephemeral", action=argparse.BooleanOptionalAction, default=True,
                                 help="remove the device when it goes offline (default: on)")
            command.add_argument("--no-preauthorized", action="store_true",
                                 help="require admin approval for devices using this key")
            command.add_argument("--expiry", type=int, default=900,
                                 help="key lifetime in seconds (default: %(default)s)")
            command.add_argument("--description", default="tailscalekit",
                                 help="shown in the admin console (max 50 chars)")
            command.add_argument("--json", action="store_true", help='print {"id","key","expires"}')
        if name == "wait-online":
            command.add_argument("hostname")
            command.add_argument("--timeout", type=_positive, default=240,
                                 help="maximum wait in seconds (default: %(default)s)")
            command.add_argument("--after", help="only devices created after this ISO-8601 time")
            command.add_argument("--tag", help="only devices carrying this tag")
            command.add_argument("--json", action="store_true", help="print the device JSON")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    try:
        try:
            args = _parser().parse_args(argv)
        except SystemExit as error:
            if isinstance(error.code, int):
                return error.code
            return 0 if error.code is None else 2
        code = _COMMANDS[args.command](args)
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        try:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")
        except OSError:
            pass
        return 1
    except KeyboardInterrupt:
        return 130
    except (TailscaleError, ValueError, TypeError, OSError) as error:
        _error(error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
