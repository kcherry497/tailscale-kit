#!/usr/bin/env bash
# tailscalekit pod bootstrap: join a container (e.g. a RunPod pod) to your tailnet.
#
#   TS_AUTHKEY=tskey-auth-... TS_HOSTNAME=llm-mypod bash bootstrap.sh
#
# - Userspace networking (no TUN device needed in containers). Inbound tailnet traffic reaches
#   local listeners, including ones bound to 127.0.0.1.
# - State lives in $TS_STATE_DIR (default /workspace/tailscale) so a restarted container
#   rejoins without a new key. TS_AUTHKEY is used only when not yet authenticated.
# - The key is never printed or put in argv (it goes to tailscale via a 0600 file), and is
#   unset from the environment immediately.
# - Installs the static tailscale binaries (pinned version) when missing.
# Prints "TAILSCALEKIT TAILNET_UP ip=<100.x> hostname=<name>" on success; exits 1 on failure.
set -uo pipefail

TS_VERSION="${TS_VERSION:-1.104.7}"
# sha256 of tailscale_1.104.7_amd64.tgz from pkgs.tailscale.com (checked 2026-12-01).
TS_SHA256_DEFAULT_AMD64="e56693ff74a64f2591b7e819c280635a100aae1ddfb0ef058fcd052b7cd8d16c"
STATE_DIR="${TS_STATE_DIR:-/workspace/tailscale}"
SOCKET="${TS_SOCKET:-/tmp/tailscaled.sock}"
HOSTNAME_WANTED="${TS_HOSTNAME:-${RUNPOD_POD_ID:-$(hostname)}}"
KEY="${TS_AUTHKEY:-}"
unset TS_AUTHKEY

log() { printf 'TAILSCALEKIT %s\n' "$*"; }

if ! command -v tailscaled >/dev/null 2>&1; then
    arch=$(uname -m); case "$arch" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; esac
    tmp=$(mktemp -d)
    if ! curl -fsSL "https://pkgs.tailscale.com/stable/tailscale_${TS_VERSION}_${arch}.tgz" -o "$tmp/ts.tgz"; then
        log "INSTALL_FAILED version=$TS_VERSION"; exit 1
    fi
    if [ "$TS_VERSION" = 1.104.7 ] && [ "$arch" = amd64 ]; then
        echo "$TS_SHA256_DEFAULT_AMD64  $tmp/ts.tgz" | sha256sum -c - >/dev/null 2>&1 \
            || { log "INSTALL_FAILED reason=sha256-mismatch"; exit 1; }
    fi
    tar -xzf "$tmp/ts.tgz" -C "$tmp"
    install -m 0755 "$tmp/tailscale_${TS_VERSION}_${arch}/tailscale" "$tmp/tailscale_${TS_VERSION}_${arch}/tailscaled" /usr/local/bin/
fi

mkdir -p "$STATE_DIR" "$(dirname "$SOCKET")"
if ! tailscale --socket="$SOCKET" status >/dev/null 2>&1; then
    nohup tailscaled --tun=userspace-networking --statedir="$STATE_DIR" --socket="$SOCKET" \
        >"$STATE_DIR/tailscaled.log" 2>&1 &
    for _ in $(seq 1 30); do
        # The daemon is ready once it answers status (it does even before login).
        tailscale --socket="$SOCKET" status --json >/dev/null 2>&1 && break
        sleep 1
    done
fi

up_args=(--hostname="$HOSTNAME_WANTED" --accept-dns=false)
backend=$(tailscale --socket="$SOCKET" status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("BackendState",""))' 2>/dev/null || true)
if [ "$backend" != "Running" ]; then
    if [ -n "$KEY" ]; then
        # Hand the key over in a 0600 file, not argv (argv is world-readable via /proc). Prefer
        # RAM-backed /dev/shm, and remove the file even if we are interrupted.
        keyfile=$(umask 077; mktemp -p /dev/shm 2>/dev/null || mktemp)
        trap 'rm -f "$keyfile"' EXIT
        trap 'rm -f "$keyfile"; exit 1' INT TERM HUP
        printf '%s' "$KEY" > "$keyfile"
        KEY=""
        joined=0
        timeout 60 tailscale --socket="$SOCKET" up "${up_args[@]}" --auth-key="file:$keyfile" >/dev/null 2>&1 && joined=1
        rm -f "$keyfile"
        trap - EXIT INT TERM HUP
        [ "$joined" = 1 ] || { log "TAILNET_JOIN_FAILED"; exit 1; }
    else
        timeout 30 tailscale --socket="$SOCKET" up "${up_args[@]}" >/dev/null 2>&1 \
            || { log "TAILNET_JOIN_FAILED reason=no-key-and-no-saved-state"; exit 1; }
    fi
fi
KEY=""
ip=$(tailscale --socket="$SOCKET" ip -4 2>/dev/null | head -n1)
log "TAILNET_UP ip=${ip:-unknown} hostname=$HOSTNAME_WANTED"
