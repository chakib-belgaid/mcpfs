#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=examples/fuse.sh
source "$(dirname -- "$0")/../fuse.sh"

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
