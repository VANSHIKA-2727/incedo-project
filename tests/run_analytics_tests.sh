#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
case "${1-}" in '') sanitize=false;; --sanitize) sanitize=true;; *) echo 'Usage: sh tests/run_analytics_tests.sh [--sanitize]' >&2;exit 2;; esac
sh tests/run_parser_tests.sh "$@"
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude \
 src/call_analytics.c src/csv_parser.c src/call_validator.c \
 tests/test_call_analytics.c -lm -o build/test_call_analytics
./build/test_call_analytics
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -DCALL_ANALYTICS_TESTING -DCSV_PARSER_TESTING -Iinclude \
 src/call_analytics.c src/csv_parser.c src/call_validator.c \
 tests/test_call_analytics.c -lm -o build/test_call_analytics_faults
./build/test_call_analytics_faults
if "$sanitize";then
 clang -std=c11 -Wall -Wextra -Wpedantic -Werror -g -O1 \
 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
 -DCALL_ANALYTICS_TESTING -DCSV_PARSER_TESTING -Iinclude \
 src/call_analytics.c src/csv_parser.c src/call_validator.c \
 tests/test_call_analytics.c -lm -o build/test_call_analytics_sanitize
 ./build/test_call_analytics_sanitize
fi
