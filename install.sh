#!/usr/bin/env bash
set -euo pipefail

# Report all installation failures consistently.
die() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

# Keep the invoked interpreter path intact, including venv symlinks.
resolve_python() {
    local resolved directory
    resolved=$(command -v -- "$1") || die "interpreter not found: $1"
    [ -f "$resolved" ] && [ -x "$resolved" ] || die "interpreter not executable: $1"
    directory=$(cd -- "$(dirname -- "$resolved")" && pwd -P) || die "cannot resolve interpreter: $1"
    printf '%s/%s\n' "$directory" "$(basename -- "$resolved")"
}

# Validate the version and query installation metadata in one interpreter call.
python_info() {
    "$1" -c 'import os, sys, sysconfig
if sys.version_info < (3, 9):
    sys.exit(1)
in_venv = sys.prefix != sys.base_prefix
print(int(in_venv))
print(sysconfig.get_path("purelib"))
print(int(not in_venv and os.path.isfile(os.path.join(sysconfig.get_path("stdlib"), "EXTERNALLY-MANAGED"))))
' || die "cannot inspect $1; Python >= 3.9 is required"
}

# Select only the venv site, writable unmanaged site, or interpreter user site.
pth_dir_for() {
    local py=$1 in_venv=$2 purelib=$3 managed=$4 directory
    if [ "$in_venv" = 1 ]; then
        directory=$purelib
    elif [ "$managed" = 0 ] && [ -d "$purelib" ] && [ -w "$purelib" ]; then
        directory=$purelib
    else
        if [ "$managed" = 0 ]; then
            printf 'install.sh: %s: purelib unavailable or not writable; using user site\n' "$py" >&2
        fi
        # The site CLI also returns a nonzero status when user sites are disabled.
        if directory=$("$py" -m site --user-site); then
            :
        elif [ -z "$directory" ]; then
            die "cannot determine user site for $py"
        fi
    fi
    [ -n "$directory" ] || die "empty installation directory for $py"
    mkdir -p -- "$directory" || die "cannot create directory: $directory"
    [ -w "$directory" ] || die "directory not writable: $directory"
    printf '%s\n' "$directory"
}

# Replace a destination with a complete, correctly permissioned sibling file.
write_atomic() {
    local destination=$1 mode=$2 directory name temporary
    directory=$(dirname -- "$destination")
    name=$(basename -- "$destination")
    [ ! -d "$destination" ] || die "destination is a directory: $destination"
    temporary=$(mktemp "$directory/.$name.XXXXXX") || die "cannot create temporary file in $directory"
    if ! cat > "$temporary" || ! chmod "$mode" "$temporary" || ! mv -f -- "$temporary" "$destination"; then
        rm -f -- "$temporary"
        die "cannot write $destination"
    fi
}

# Quote literal paths for a POSIX shell, including embedded apostrophes.
shell_quote() {
    local value=$1
    value=${value//\'/\'\\\'\'}
    printf "'%s'" "$value"
}

# Publish a launcher that works even when the selected site is disabled.
write_launcher() {
    local directory=$1 py=$2
    mkdir -p -- "$directory" || die "cannot create launcher directory: $directory"
    directory=$(cd -- "$directory" && pwd -P) || die "cannot resolve launcher directory: $directory"
    printf '%s\n' '#!/bin/sh' \
        "PYTHONPATH=$(shell_quote "$repo_dir")\${PYTHONPATH:+:\$PYTHONPATH}" \
        'export PYTHONPATH' \
        "exec $(shell_quote "$py") -m tailscalekit \"\$@\"" |
        write_atomic "$directory/tailscalekit" 755
    printf 'tailscalekit launcher: %s/tailscalekit\n' "$directory"
    case ":${PATH:-}:" in
        *":$directory:"*) ;;
        *) printf 'Hint: add %s to PATH\n' "$directory" ;;
    esac
}

# Check import visibility from a neutral working directory and warn on mismatch.
verify_import() {
    local py=$1 actual
    if actual=$(cd / && "$py" -c 'import tailscalekit, os; print(os.path.dirname(os.path.dirname(os.path.abspath(tailscalekit.__file__))))' 2>/dev/null) &&
        [ "$actual" = "$repo_dir" ]; then
        return 0
    fi
    printf 'install.sh: WARNING: %s import did not resolve to %s (reported: %s); user site may be disabled\n' \
        "$py" "$repo_dir" "${actual:-import failed}" >&2
}

for argument in "$@"; do
    case "$argument" in
        --help|-h)
            printf 'Usage: ./install.sh [PYTHON ...]\nDefault interpreter: python3\n'
            exit 0
            ;;
    esac
done

repo_dir=$(cd -- "$(dirname -- "$0")" && pwd -P) || die 'cannot resolve repository directory'
if [ "$#" -eq 0 ]; then
    set -- python3
fi
first_python=
for argument in "$@"; do
    py=$(resolve_python "$argument")
    [ -n "$first_python" ] || first_python=$py
    info=$(python_info "$py")
    {
        IFS= read -r in_venv
        IFS= read -r purelib
        IFS= read -r externally_managed
    } <<< "$info"
    directory=$(pth_dir_for "$py" "$in_venv" "$purelib" "$externally_managed")
    printf '%s\n' "$repo_dir" | write_atomic "$directory/tailscalekit.pth" 644
    verify_import "$py"
    printf 'tailscalekit: %s → %s/tailscalekit.pth\n' "$py" "$directory"
done

bin_dir=${TAILSCALEKIT_BIN:-}
if [ -z "$bin_dir" ]; then
    [ -n "${HOME:-}" ] || die 'HOME must be set when TAILSCALEKIT_BIN is unset'
    bin_dir=$HOME/.local/bin
fi
write_launcher "$bin_dir" "$first_python"
