"""tailscalekit: dependency-free Tailscale API control for Python, Bash and the CLI."""

__version__ = "0.1.0"

from .client import (  # noqa: E402
    Tailscale,
    TailscaleError,
    TailscaleTimeoutError,
    device_ip,
    policy_allows_all,
    public_device,
    redact,
)

__all__ = [
    "Tailscale", "TailscaleError", "TailscaleTimeoutError",
    "device_ip", "policy_allows_all", "public_device", "redact", "__version__",
]
