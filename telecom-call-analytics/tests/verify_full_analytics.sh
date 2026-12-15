#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
expected=2d5bc303e966cc283f727c6636d6550410c39cada36741b9c10d7ba5e9d34544
before=$(shasum -a 256 data/dropped_call_records.csv | cut -d ' ' -f 1)
if [ "$before" != "$expected" ];then
 echo "Dataset differs from historical SHA-256: $before; input left unchanged" >&2
 exit 1
fi
clang --analyze -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude \
 src/call_analytics.c src/csv_parser.c src/call_validator.c \
 -Xanalyzer -analyzer-output=text
make build/libcallanalytics.a build/sanitize/libcallanalytics.a
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -O2 -Iinclude \
 examples/analytics_inspect.c build/libcallanalytics.a -lm -o build/analytics_inspect
./build/analytics_inspect data/dropped_call_records.csv --all > build/analytics_full.tsv
python3 tests/reference_analytics.py data/dropped_call_records.csv build/analytics_full.tsv
clang -std=c11 -Wall -Wextra -Wpedantic -Werror -g -O1 \
 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -Iinclude \
 examples/analytics_inspect.c build/sanitize/libcallanalytics.a -lm -o build/analytics_inspect_sanitize
./build/analytics_inspect_sanitize data/dropped_call_records.csv --all > build/analytics_full_sanitize.tsv
python3 tests/reference_analytics.py data/dropped_call_records.csv build/analytics_full_sanitize.tsv
after=$(shasum -a 256 data/dropped_call_records.csv | cut -d ' ' -f 1)
[ "$before" = "$after" ]
printf 'PASS: before/after SHA-256 unchanged: %s\n' "$after"
