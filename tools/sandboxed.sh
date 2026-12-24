#!/bin/sh
# sandboxed.sh <command...>   Runs it with kernel-enforced loopback-only networking.
exec /usr/bin/sandbox-exec -f "$(cd "$(dirname "$0")" && pwd)/loopback.sb" "$@"
