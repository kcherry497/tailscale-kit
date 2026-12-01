# Usage: . "$(tailscalekit bash-lib)"
# ts_authkey [authkey flags...]: mint a key, print it; returns the CLI status.
# ts_ip HOST|ID: tailnet IPv4; returns 0, or 1 when unknown.
# ts_wait_online HOST [TIMEOUT]: wait for a connected device, print its IP; failures return 1.
# ts_delete HOST|ID: remove a device, print the HTTP code; missing returns 0 (already gone).
# ts_revoke KEYID: revoke a key and verify it; returns the CLI status.
# Missing required arguments return 2 with stderr.
# Credentials: TS_API_KEY, or TS_OAUTH_CLIENT_ID + TS_OAUTH_CLIENT_SECRET, exported only in the
# CLI subshell, never argv. TAILSCALEKIT_CLI overrides the CLI command (default tailscalekit).

# Keep exports and function-CLI side effects out of the sourcing shell.
_tsk_cli() (
    local name
    for name in TS_API_KEY TS_OAUTH_CLIENT_ID TS_OAUTH_CLIENT_SECRET TS_TAILNET TS_API_URL; do
        if [ -n "${!name:-}" ]; then
            export "$name"
        fi
    done
    "${TAILSCALEKIT_CLI:-tailscalekit}" "$@"
)

ts_authkey() {
    _tsk_cli authkey "$@"
}

ts_ip() {
    if [ -z "${1:-}" ]; then
        printf '%s\n' 'ts_ip: HOST is required' >&2
        return 2
    fi
    _tsk_cli ip "$1" || return 1
}

ts_wait_online() {
    if [ -z "${1:-}" ]; then
        printf '%s\n' 'ts_wait_online: HOST is required' >&2
        return 2
    fi
    _tsk_cli wait-online "$1" --timeout "${2:-240}" || return 1
}

# A device that is already gone is the outcome the caller wanted.
ts_delete() {
    local status=0
    if [ -z "${1:-}" ]; then
        printf '%s\n' 'ts_delete: HOST is required' >&2
        return 2
    fi
    _tsk_cli delete "$1" || status=$?
    case "$status" in
        0|3) return 0 ;;
        *) return 1 ;;
    esac
}

ts_revoke() {
    if [ -z "${1:-}" ]; then
        printf '%s\n' 'ts_revoke: KEYID is required' >&2
        return 2
    fi
    _tsk_cli revoke "$1"
}
