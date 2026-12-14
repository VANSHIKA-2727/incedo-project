# Reusable C11 library and its CLI clients; test logic stays in existing scripts.
ifeq ($(origin CC),default)
CC := clang
endif
AR ?= ar
CFLAGS ?= -O2
LDLIBS ?= -lm
STRICT = -std=c11 -Wall -Wextra -Wpedantic -Werror
SANITIZE = -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

LIB_SOURCES = src/csv_parser.c src/call_validator.c src/call_analytics.c src/call_report.c
CLI_SOURCES = src/main.c src/report_files.c
LIB_OBJECTS = $(patsubst src/%.c,build/obj/%.o,$(LIB_SOURCES))
CLI_OBJECTS = $(patsubst src/%.c,build/obj/%.o,$(CLI_SOURCES))
SAN_LIB_OBJECTS = $(patsubst src/%.c,build/sanitize/obj/%.o,$(LIB_SOURCES))
SAN_CLI_OBJECTS = $(patsubst src/%.c,build/sanitize/obj/%.o,$(CLI_SOURCES))
OBJECTS = $(LIB_OBJECTS) $(CLI_OBJECTS) build/obj/basic_usage.o \
          $(SAN_LIB_OBJECTS) $(SAN_CLI_OBJECTS) build/sanitize/obj/basic_usage.o

.PHONY: all example sanitize test test-sanitize clean help
all: build/libcallanalytics.a build/call_analytics
example: build/basic_usage
sanitize: build/call_analytics_sanitize build/basic_usage_sanitize

build/libcallanalytics.a: $(LIB_OBJECTS) Makefile
	rm -f $@
	$(AR) rcs $@ $(LIB_OBJECTS)

build/sanitize/libcallanalytics.a: $(SAN_LIB_OBJECTS) Makefile
	rm -f $@
	$(AR) rcs $@ $(SAN_LIB_OBJECTS)

build/call_analytics: $(CLI_OBJECTS) build/libcallanalytics.a Makefile
	$(CC) $(CFLAGS) $(STRICT) $(LDFLAGS) -o $@ $(CLI_OBJECTS) build/libcallanalytics.a $(LDLIBS)

build/call_analytics_sanitize: $(SAN_CLI_OBJECTS) build/sanitize/libcallanalytics.a Makefile
	$(CC) $(CFLAGS) $(STRICT) $(SANITIZE) $(LDFLAGS) -o $@ $(SAN_CLI_OBJECTS) build/sanitize/libcallanalytics.a $(LDLIBS)

build/basic_usage: build/obj/basic_usage.o build/libcallanalytics.a Makefile
	$(CC) $(CFLAGS) $(STRICT) $(LDFLAGS) -o $@ build/obj/basic_usage.o build/libcallanalytics.a $(LDLIBS)

build/basic_usage_sanitize: build/sanitize/obj/basic_usage.o build/sanitize/libcallanalytics.a Makefile
	$(CC) $(CFLAGS) $(STRICT) $(SANITIZE) $(LDFLAGS) -o $@ build/sanitize/obj/basic_usage.o build/sanitize/libcallanalytics.a $(LDLIBS)

build/obj/%.o: src/%.c Makefile | build/obj
	$(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) $(STRICT) -MMD -MP -c $< -o $@

build/sanitize/obj/%.o: src/%.c Makefile | build/sanitize/obj
	$(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) $(STRICT) $(SANITIZE) -MMD -MP -c $< -o $@

build/obj/basic_usage.o: examples/basic_usage.c Makefile | build/obj
	$(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) $(STRICT) -MMD -MP -c $< -o $@

build/sanitize/obj/basic_usage.o: examples/basic_usage.c Makefile | build/sanitize/obj
	$(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) $(STRICT) $(SANITIZE) -MMD -MP -c $< -o $@

build/obj build/sanitize/obj:
	mkdir -p $@

test: all example
	+sh tests/run_tests.sh

test-sanitize: all example sanitize
	+sh tests/run_tests.sh --sanitize

# Explicit generated compilation targets only: keep datasets, reports and evidence.
TEST_NAMES = test_headers test_csv_parser test_csv_parser_faults test_csv_parser_sanitize \
             test_call_validator test_call_validator_sanitize test_call_analytics \
             test_call_analytics_faults test_call_analytics_sanitize test_call_report \
             test_call_report_faults test_call_report_sanitize call_analytics_faults \
             call_analytics_faults_sanitize analytics_inspect analytics_inspect_sanitize measure_reports
BINARIES = build/call_analytics build/call_analytics_sanitize build/basic_usage \
           build/basic_usage_sanitize $(addprefix build/,$(TEST_NAMES))
clean:
	rm -rf build/obj build/sanitize $(addsuffix .dSYM,$(BINARIES))
	rm -f build/libcallanalytics.a $(BINARIES)

help:
	@echo 'make                Build reusable archive and CLI'
	@echo 'make example        Build public-API usage example'
	@echo 'make sanitize       Build instrumented archive, CLI and example'
	@echo 'make test           Run retained regressions and packaging checks'
	@echo 'make test-sanitize  Also run ASan/UBSan against instrumented archives'
	@echo 'make clean          Remove compilation artifacts; preserve data/reports/evidence'
	@echo 'CC, AR, CPPFLAGS, CFLAGS, LDFLAGS, LDLIBS may be overridden.'
	@echo 'After changing compiler/flags, run make clean before rebuilding.'

-include $(OBJECTS:.o=.d)
