# Contributing to tailscalekit

Thanks for helping. A few ground rules keep this toolkit small and safe to depend on.

## Ground rules

- **Standard library only.** No runtime dependencies. Tests use `unittest`.
- **Python 3.9+ and Bash 3.2+.** The Bash library has to keep working on the macOS system Bash.
- **Offline tests for every behavior change.** HTTP is mocked; the suite must never touch the real Tailscale API.
- **Key safety is a feature.** Minted keys default to single-use, short-lived and pre-approved; keys never go in argv, logs or error text, and revocation is verified with the `invalid` flag.
- **Never log or print the API key.** Keys come from the environment only, never argv.

## Development

```bash
git clone https://github.com/kcherry497/tailscale-kit.git
cd tailscale-kit
python3 -m unittest discover -s tests -v
```

To run the shell tests under several Bash builds (for example a Bash 3.2 binary), pass absolute paths:

```bash
TAILSCALEKIT_TEST_BASHES=/path/to/bash3.2:/bin/bash python3 -m unittest discover -s tests -v
```

## Pull requests

1. Open an issue first for anything larger than a small fix.
2. Keep each PR focused, with tests.
3. Add a line under an "Unreleased" heading in `CHANGELOG.md`.
4. CI must pass on every Python version and under Bash 3.2.57. The separate macOS workflow should pass too; it can lag when GitHub's macOS runners are busy.

## Reporting Tailscale API changes

If the Tailscale API changes shape, an issue with a redacted response body (strip keys, node keys and anything identifying) is the most useful report you can file.
