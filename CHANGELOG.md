# Changelog

All notable changes to this project are documented here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-01

- First release: `Tailscale` client (API key or OAuth client), devices (list/find/get/delete), auth keys (mint with safe defaults, list, get, revoke, verify revocation via `invalid`), policy fetch and default-allow check, `wait_online`.
- `tailscalekit` CLI, Bash library (Bash 3.2+), and a container `pod-bootstrap` script (userspace tailscaled, key via 0600 file, sha256-pinned static install).

[Unreleased]: https://github.com/kcherry497/tailscale-kit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/kcherry497/tailscale-kit/releases/tag/v0.1.0
