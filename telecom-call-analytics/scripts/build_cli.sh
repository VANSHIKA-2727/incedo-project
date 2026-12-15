#!/bin/sh
# Compatibility entry point: Makefile is the single production build definition.
set -eu
cd "$(dirname "$0")/.."
case "${1-}" in
    '') exec make all ;;
    --sanitize) exec make sanitize ;;
    *) echo 'Usage: sh scripts/build_cli.sh [--sanitize]' >&2; exit 2 ;;
esac
