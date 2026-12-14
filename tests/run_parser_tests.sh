#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
case "${1-}" in
    '') sanitize=false ;;
    --sanitize) sanitize=true ;;
    *) echo 'Usage: sh tests/run_parser_tests.sh [--sanitize]' >&2; exit 2 ;;
esac
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude \
    tests/test_headers.c -o build/test_headers
./build/test_headers
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude \
    src/csv_parser.c src/call_validator.c tests/test_csv_parser.c \
    -o build/test_csv_parser
./build/test_csv_parser
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -DCSV_PARSER_TESTING -Iinclude \
    src/csv_parser.c src/call_validator.c tests/test_csv_parser.c \
    -o build/test_csv_parser_faults
./build/test_csv_parser_faults
for header in include/*.h; do
    printf '#include "%s"\n' "${header#include/}" |
        clang -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -x c -fsyntax-only -
done
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude \
    src/call_validator.c tests/test_call_validator.c \
    -o build/test_call_validator
./build/test_call_validator
if "$sanitize"; then
    clang -std=c11 -Wall -Wextra -Wpedantic -Werror -g -O1 \
        -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
        -DCSV_PARSER_TESTING -Iinclude src/csv_parser.c src/call_validator.c \
        tests/test_csv_parser.c -o build/test_csv_parser_sanitize
    ./build/test_csv_parser_sanitize
    clang -std=c11 -Wall -Wextra -Wpedantic -Werror -g -O1 \
        -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
        -Iinclude src/call_validator.c \
        tests/test_call_validator.c -o build/test_call_validator_sanitize
    ./build/test_call_validator_sanitize
fi
