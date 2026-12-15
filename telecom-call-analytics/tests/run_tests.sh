#!/bin/sh
# One entry point; existing module runners retain their independent commands.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
sanitize=false
full=false
for option in "$@"; do
    case "$option" in
        --sanitize) sanitize=true ;;
        --full) full=true ;;
        *) echo 'Usage: sh tests/run_tests.sh [--sanitize] [--full]' >&2; exit 2 ;;
    esac
done
if "$sanitize"; then
    sh tests/run_report_tests.sh --sanitize
else
    sh tests/run_report_tests.sh
fi
if "$sanitize"; then
    make example sanitize
    python3 tests/verify_library.py --sanitize
else
    make example
    python3 tests/verify_library.py
fi
if "$full"; then
    # This existing analytics verifier intentionally checks both build variants.
    sh tests/verify_full_analytics.sh
    python3 tests/verify_full_reports.py
    if "$sanitize"; then
        python3 tests/verify_full_reports.py --sanitized
    fi
fi
