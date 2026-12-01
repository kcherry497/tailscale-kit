# Security policy

## Supported versions

Security fixes go into the latest release.

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's private vulnerability reporting instead: **Security → Report a vulnerability** on this repository.

Things worth reporting include:

- any path where the API key could reach argv, logs, error messages, or output;
- any path where a minted auth key could reach argv, logs or output other than `authkey`'s intended stdout;
- any way `pod-bootstrap` could leave the key on disk or in a process environment;
- anything in `install.sh` that writes outside the documented locations.

You should get a reply within a few days.
