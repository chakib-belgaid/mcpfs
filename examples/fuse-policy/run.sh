#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=examples/fuse.sh
source "$(dirname -- "$0")/../fuse.sh"

case $(uname -s) in
    Darwin)
        if ! command -v docker >/dev/null; then
            printf 'This demo requires a running Docker Desktop on macOS.\n' >&2
            exit 1
        fi
        exec docker run --rm --device /dev/fuse --cap-add SYS_ADMIN \
            --mount "type=bind,source=$repo_root,target=/mcpfs,readonly" \
            --workdir /mcpfs --env CARGO_TARGET_DIR=/tmp/mcpfs-target \
            rust:1.100-bookworm sh -ec '
                apt-get update -qq
                apt-get install -y -qq --no-install-recommends fuse3
                exec ./examples/fuse-policy/run.sh
            '
        ;;
    Linux) ;;
    *)
        printf 'Run this demo on Linux or on macOS with Docker Desktop.\n' >&2
        exit 1
        ;;
esac

mount_demo() {
    exec "$driver" mount stdio:// "$1" \
        --allow-resource 'foo://a/b' \
        --allow-resource 'skill://org/demo' \
        --deny-resource 'skill://org/demo/ref' \
        --allow-tool do_stuff \
        --allow-tool lookup \
        --no-exec-tool lookup \
        --max-tool-calls do_stuff=1 \
        -- python3 "$server"
}

show_budget() {
    python3 -c '
import os
import sys

remaining = os.getxattr(sys.argv[1], "user.mcp.remaining_calls").decode()
print(f"Remaining calls: {remaining}")
' "$1"
}

expect_denied() {
    local message
    # Bash reads the script so the call reaches the mount's ioctl policy.
    if message=$(LC_ALL=C bash "$@" 2>&1); then
        printf 'Expected the mount to deny %s\n' "$1" >&2
        return 1
    fi
    printf '%s\n' "$message"
    [[ $message == *'os error 13'* ]]
}

show_demo() {
    local mount=$1
    local tool="$mount/tools/do_stuff"

    printf '\nTools visible to the job\n'
    ls -1 "$mount/tools"
    printf '\nVisible document and skill files\n'
    cat "$mount/resources/foo/a/b/c"
    ls -1 "$mount/skills/org/demo"

    printf '\nInspect lookup and try to invoke it\n'
    bash "$mount/tools/lookup" --help
    expect_denied "$mount/tools/lookup" '{}'

    printf '\nUse the one-call budget and try again\n'
    show_budget "$tool"
    "$tool" --foo 7
    show_budget "$tool"
    expect_denied "$tool" --foo 8
}

run_fuse_demo
