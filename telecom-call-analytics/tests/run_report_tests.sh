#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
case "${1-}" in '') sanitize=false;; --sanitize) sanitize=true;; *) echo 'Usage: sh tests/run_report_tests.sh [--sanitize]' >&2;exit 2;; esac
sh tests/run_analytics_tests.sh "$@"
sh scripts/build_cli.sh
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude \
 src/call_report.c src/call_analytics.c src/call_validator.c \
 tests/test_call_report.c -lm -o build/test_call_report
./build/test_call_report
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -DCALL_REPORT_TESTING -Iinclude \
 src/call_report.c src/call_analytics.c src/call_validator.c \
 tests/test_call_report.c -lm -o build/test_call_report_faults
./build/test_call_report_faults
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -DCLI_IO_TESTING -DCSV_PARSER_TESTING -DCALL_ANALYTICS_TESTING -Iinclude \
 src/main.c src/report_files.c src/call_report.c src/call_analytics.c src/csv_parser.c \
 src/call_validator.c tests/cli_fault_hooks.c -lm -o build/call_analytics_faults
python3 tests/test_cli.py build/call_analytics build/call_analytics_faults
if "$sanitize";then
 sh scripts/build_cli.sh --sanitize
 clang -std=c11 -Wall -Wextra -Wpedantic -Werror -g -O1 -fsanitize=address,undefined \
 -fno-sanitize-recover=all -fno-omit-frame-pointer -DCALL_REPORT_TESTING -Iinclude \
 src/call_report.c src/call_analytics.c src/call_validator.c \
 tests/test_call_report.c -lm -o build/test_call_report_sanitize
 ./build/test_call_report_sanitize
 clang -std=c11 -Wall -Wextra -Wpedantic -Werror -g -O1 -fsanitize=address,undefined \
 -fno-sanitize-recover=all -fno-omit-frame-pointer -DCLI_IO_TESTING -DCSV_PARSER_TESTING -DCALL_ANALYTICS_TESTING -Iinclude \
 src/main.c src/report_files.c src/call_report.c src/call_analytics.c src/csv_parser.c \
 src/call_validator.c tests/cli_fault_hooks.c -lm -o build/call_analytics_faults_sanitize
 python3 tests/test_cli.py build/call_analytics_sanitize build/call_analytics_faults_sanitize
fi
