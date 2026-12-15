#include "csv_parser.h"
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expression) do { if (!(expression)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expression); \
    exit(EXIT_FAILURE); } } while (0)

static size_t tests_run;
typedef struct { size_t headers, rows, issues, last_row; ValidationResult last; } Diagnostics;
static void diagnostic(size_t row, const ValidationResult *result, void *context)
{
    Diagnostics *log = context;
    if (row == 0) ++log->headers;
    else { ++log->rows; CHECK(row >= log->last_row); log->last_row = row; }
    CHECK(result->severity != VALIDATION_VALID);
    CHECK(result->issue_count > 0);
    CHECK(strstr(result->message, "+234") == NULL);
    log->issues += result->issue_count;
    log->last = *result;
}

#ifdef CSV_PARSER_TESTING
static size_t allocations, live_allocations, fail_allocation = SIZE_MAX;
static size_t reads, fail_read = SIZE_MAX;
static bool injected_read_error, fail_close;
void *csv_test_realloc(void *storage, size_t bytes)
{
    bool fresh = storage == NULL;
    void *result;
    if (allocations++ == fail_allocation) return NULL;
    result = realloc(storage, bytes);
    if (result && fresh) ++live_allocations;
    return result;
}
void *csv_test_calloc(size_t count, size_t bytes)
{
    void *result;
    if (allocations++ == fail_allocation) return NULL;
    result = calloc(count, bytes);
    if (result) ++live_allocations;
    return result;
}
void csv_test_free(void *storage)
{
    if (storage) { CHECK(live_allocations > 0); --live_allocations; }
    free(storage);
}
size_t csv_test_read(void *buffer, size_t size, size_t count, FILE *file)
{
    if (reads++ == fail_read) { injected_read_error = true; return 0; }
    return fread(buffer, size, count, file);
}
int csv_test_error(FILE *file) { return injected_read_error || ferror(file); }
int csv_test_close(FILE *file)
{
    int result = fclose(file);
    return fail_close ? EOF : result;
}
static void reset_faults(void)
{
    CHECK(live_allocations == 0);
    allocations = reads = 0;
    fail_allocation = fail_read = SIZE_MAX;
    injected_read_error = fail_close = false;
}
#endif

typedef struct {
    const char *name;
    CallError error;
    size_t rows, valid, invalid, malformed, missing, duplicates, header_warnings;
} Case;
static const Case cases[] = {
    {"normal", CALL_OK, 1,1,0,0,0,0,0},
    {"quoted", CALL_OK, 1,1,0,0,0,0,0},
    {"comma", CALL_OK, 1,1,0,0,0,0,0},
    {"escaped", CALL_OK, 1,1,0,0,0,0,0},
    {"empty_required", CALL_OK, 1,0,1,0,1,0,0},
    {"whitespace", CALL_OK, 1,0,1,0,1,0,0},
    {"missing_header", CALL_ERROR_SCHEMA, 0,0,0,0,0,0,0},
    {"duplicate_header", CALL_ERROR_SCHEMA, 0,0,0,0,0,0,0},
    {"extra_header", CALL_OK, 1,1,0,0,0,0,1},
    {"extra_value", CALL_OK, 1,0,1,1,0,0,0},
    {"missing_value", CALL_OK, 1,0,1,1,0,0,0},
    {"empty", CALL_ERROR_SCHEMA, 0,0,0,0,0,0,0},
    {"header_only", CALL_OK, 0,0,0,0,0,0,0},
    {"header_eof", CALL_OK, 0,0,0,0,0,0,0},
    {"crlf", CALL_OK, 1,1,0,0,0,0,0},
    {"bom", CALL_OK, 1,1,0,0,0,0,0},
    {"bom_only", CALL_ERROR_SCHEMA, 0,0,0,0,0,0,0},
    {"short_bom", CALL_ERROR_SCHEMA, 0,0,0,0,0,0,0},
    {"unclosed", CALL_OK, 1,0,1,1,0,0,0},
    {"quote_recovery", CALL_OK, 2,1,1,1,0,0,0},
    {"after_quote", CALL_OK, 2,1,1,1,0,0,0},
    {"multiline", CALL_OK, 1,1,0,0,0,0,0},
    {"multiline_crlf", CALL_OK, 1,1,0,0,0,0,0},
    {"long_field", CALL_OK, 1,0,1,0,0,0,0},
    {"limit_field", CALL_OK, 1,1,0,0,0,0,0},
    {"huge", CALL_OK, 1,0,1,0,0,0,0},
    {"duplicates", CALL_OK, 2,1,1,0,0,1,0},
    {"multiple", CALL_OK, 3,3,0,0,0,0,0},
    {"growth", CALL_OK, 2501,2500,1,0,0,1,0},
    {"bad_number", CALL_OK, 1,0,1,0,0,0,0},
    {"nan", CALL_OK, 1,0,1,0,0,0,0},
    {"infinity", CALL_OK, 1,0,1,0,0,0,0},
    {"overflow", CALL_OK, 1,0,1,0,0,0,0},
    {"underflow", CALL_OK, 1,0,1,0,0,0,0},
    {"hex", CALL_OK, 1,0,1,0,0,0,0},
    {"numeric_whitespace", CALL_OK, 1,0,1,0,0,0,0},
    {"negative", CALL_OK, 1,0,1,0,0,0,0},
    {"decimals", CALL_OK, 1,1,0,0,0,0,0},
    {"reordered", CALL_OK, 1,1,0,0,0,0,0},
    {"no_newline", CALL_OK, 1,1,0,0,0,0,0},
    {"blank_row", CALL_OK, 2,1,1,1,0,0,0},
    {"nul", CALL_OK, 2,1,1,1,0,0,0},
    {"trailing_empty", CALL_OK, 1,0,1,0,1,0,0},
    {"missing_then_duplicate", CALL_OK, 2,1,1,0,1,0,0},
    {"invalid_semantics", CALL_OK, 1,0,1,0,0,0,0},
    {"does_not_exist", CALL_ERROR_IO, 0,0,0,0,0,0,0}
};

static CallError load(const char *name, CsvLoadOptions *options, CallCollection *out,
                       ParsingStats *stats, char *error, size_t capacity)
{
    char path[256];
    CHECK(snprintf(path, sizeof path, "tests/fixtures/%s.csv", name) > 0);
    return load_call_records(path, options, out, stats, error, capacity);
}
static CsvLoadOptions options_for(Diagnostics *log)
{
    CsvLoadOptions options = call_csv_defaults();
    options.diagnostic = diagnostic;
    options.diagnostic_context = log;
    return options;
}

static void run_case(const Case *test)
{
    Diagnostics log = {0};
    CsvLoadOptions options = options_for(&log);
    CallCollection collection = {0};
    ParsingStats stats = {0};
    char error[256];
    CHECK(load(test->name, &options, &collection, &stats, error, sizeof error) == test->error);
    CHECK(stats.total_rows == test->rows);
    CHECK(stats.valid_records == test->valid);
    CHECK(stats.invalid_records == test->invalid);
    CHECK(stats.malformed_records == test->malformed);
    CHECK(stats.missing_required_fields == test->missing);
    CHECK(stats.duplicate_ids == test->duplicates);
    CHECK(stats.file_io_errors == (test->error == CALL_ERROR_IO ? 1u : 0u));
    CHECK(log.rows == test->invalid && log.headers == test->header_warnings);
    CHECK(stats.warning_records == 0);
    CHECK(collection.count == test->valid);
    CHECK(collection.capacity >= collection.count && !collection.attempts_complete);
    if (test->error == CALL_OK) {
        CHECK(!error[0]);
        CHECK(stats.total_rows == stats.valid_records + stats.invalid_records);
        CHECK(collection.parsing.total_rows == stats.total_rows);
    } else CHECK(error[0] && collection.records == NULL);
    for (size_t i = 0; i < collection.count; ++i) {
        CHECK(collection.records[i].call_status == DROPPED);
        CHECK(collection.records[i].calling_number[0] == '+');
    }
    if (collection.count) {
        const CallRecord *r = &collection.records[0];
        CHECK(strcmp(r->timestamp, "2025-09-29 22:19:27") == 0);
        CHECK(strcmp(r->operator_name, "MTN") == 0);
        CHECK(strcmp(r->called_number, "+2341111111111") == 0);
        CHECK(strcmp(r->tower_id, "JOS-9135") == 0);
        CHECK(strcmp(r->network_type, "3G") == 0);
        CHECK(strcmp(r->drop_reason, "tower_overload") == 0);
        CHECK(fabs(r->signal_strength_dbm + 102) < 1e-12);
        CHECK(fabs(r->duration_seconds - (strcmp(test->name,"decimals") == 0 ? 325 : 320)) < 1e-12);
        if (strcmp(test->name,"comma") == 0) CHECK(strcmp(r->city,"Jos, North") == 0);
        if (strcmp(test->name,"escaped") == 0) CHECK(strcmp(r->city,"Jos \"Central\"") == 0);
        if (strcmp(test->name,"multiline") == 0) CHECK(strcmp(r->city,"Jos\nNorth") == 0);
        if (strcmp(test->name,"multiline_crlf") == 0) CHECK(strcmp(r->city,"Jos\r\nNorth") == 0);
        if (strcmp(test->name,"limit_field") == 0) CHECK(strlen(r->city) == 128);
    }
    free_call_records(&collection);
    free_call_records(&collection);
    CHECK(collection.records == NULL && collection.count == 0 && collection.capacity == 0);
    ++tests_run;
}

static void option_tests(void)
{
    Diagnostics log = {0};
    CsvLoadOptions options = options_for(&log);
    CallCollection collection = {0};
    ParsingStats stats = {0};
    char error[256];
    options.allow_extra_columns = false;
    CHECK(load("extra_header", &options, &collection, &stats, error, sizeof error) == CALL_ERROR_SCHEMA);
    ++tests_run;
    options.allow_extra_columns = true;
    options.maximum_row_bytes = 256;
    CHECK(load("oversize_recovery", &options, &collection, &stats, error, sizeof error) == CALL_OK);
    CHECK(stats.total_rows == 2 && stats.invalid_records == 1 && stats.valid_records == 1);
    CHECK(stats.malformed_records == 0 && log.last.code == ISSUE_TOO_LONG);
    CHECK(strcmp(collection.records[0].call_id,"ID2") == 0);
    free_call_records(&collection);
    ++tests_run;
    options.maximum_row_bytes = 10;
    CHECK(load("normal", &options, &collection, &stats, error, sizeof error) == CALL_ERROR_SCHEMA);
    ++tests_run;
    options = options_for(&log);
    options.dataset_type = DATASET_SYNTHETIC_ATTEMPTS;
    options.attempts_complete = true;
    CHECK(load("synthetic", &options, &collection, &stats, error, sizeof error) == CALL_OK);
    CHECK(collection.count == 3 && collection.attempts_complete);
    CHECK(collection.records[0].call_status == SUCCESS && collection.records[0].drop_reason[0] == '\0');
    CHECK(collection.records[1].call_status == DROPPED && collection.records[2].call_status == FAILED);
    free_call_records(&collection);
    ++tests_run;
    log = (Diagnostics){0};
    CHECK(load("synthetic_reject", &options, &collection, &stats, error, sizeof error) == CALL_OK);
    CHECK(collection.count == 1 && stats.duplicate_ids == 1 && !collection.attempts_complete);
    free_call_records(&collection);
    ++tests_run;
    log = (Diagnostics){0};
    CHECK(load("bad_status", &options, &collection, &stats, error, sizeof error) == CALL_OK);
    CHECK(stats.invalid_records == 1 && log.last.code == ISSUE_STATUS);
    free_call_records(&collection);
    ++tests_run;
    log = (Diagnostics){0};
    CHECK(load("empty_status", &options, &collection, &stats, error, sizeof error) == CALL_OK);
    CHECK(stats.invalid_records == 1 && stats.missing_required_fields == 1);
    free_call_records(&collection);
    ++tests_run;
    options = options_for(&log);
    CHECK(load("synthetic", &options, &collection, &stats, error, sizeof error) == CALL_ERROR_SCHEMA);
    ++tests_run;
    options.dataset_type = DATASET_SYNTHETIC_ATTEMPTS;
    CHECK(load("normal", &options, &collection, &stats, error, sizeof error) == CALL_ERROR_SCHEMA);
    ++tests_run;
    options = options_for(&log);
    CHECK(load_call_records("tests/fixtures/normal.csv", &options, &collection, &stats, NULL, 0) == CALL_OK);
    CHECK(collection.count == 1);
    /* A nonempty caller-owned output is rejected without destroying its data. */
    CHECK(load("normal", &options, &collection, &stats, error, sizeof error) == CALL_ERROR_ARGUMENT);
    CHECK(collection.count == 1 && strcmp(collection.records[0].call_id,"ID1") == 0);
    free_call_records(&collection);
    ++tests_run;
    free_call_records(NULL);
}

static void semantic_tests(void)
{
    Diagnostics log = {0};
    CsvLoadOptions options = options_for(&log);
    CallCollection collection = {0};
    ParsingStats stats;
    char error[256];
    CHECK(load("semantic_mixed", &options, &collection, &stats, error, sizeof error) == CALL_OK);
    CHECK(stats.total_rows==6 && stats.valid_records==2 && stats.invalid_records==4);
    CHECK(stats.malformed_records==1 && stats.missing_required_fields==1 && stats.duplicate_ids==1);
    CHECK(stats.warning_records==1 && log.rows==5 && log.issues==7);
    CHECK(collection.count==2 && strcmp(collection.records[0].call_id,"A")==0);
    CHECK(!collection.attempts_complete);
    free_call_records(&collection); ++tests_run;
    log=(Diagnostics){0};
    CHECK(load("semantic_warnings", &options, &collection, &stats, error, sizeof error)==CALL_OK);
    CHECK(stats.valid_records==1 && stats.warning_records==1 && log.rows==1 && log.last.issue_count==3);
    CHECK(log.last.severity==VALIDATION_WARNING);
    free_call_records(&collection); ++tests_run;
    log=(Diagnostics){0}; options.validation.reject_unknown_categories=true;
    CHECK(load("semantic_warnings", &options, &collection, &stats, error, sizeof error)==CALL_OK);
    CHECK(stats.invalid_records==1 && stats.warning_records==0 && log.last.severity==VALIDATION_INVALID);
    CHECK(log.last.issue_count==3);
    free_call_records(&collection); ++tests_run;
    log=(Diagnostics){0}; options=options_for(&log);
    options.validation.minimum_signal_dbm=-100; options.validation.maximum_signal_dbm=-80;
    options.validation.duration_warning_seconds=100;
    CHECK(load("normal", &options, &collection, &stats, error, sizeof error)==CALL_OK);
    CHECK(stats.warning_records==1 && log.last.issue_count==2);
    free_call_records(&collection); ++tests_run;
    log=(Diagnostics){0}; options=options_for(&log); options.dataset_type=DATASET_SYNTHETIC_ATTEMPTS;
    CHECK(load("synthetic", &options, &collection, &stats, error, sizeof error)==CALL_OK);
    CHECK(collection.count==3 && !collection.attempts_complete);
    free_call_records(&collection); ++tests_run;
}

static void argument_tests(void)
{
    Diagnostics log = {0};
    CsvLoadOptions options = options_for(&log), bad;
    CallCollection collection = {0};
    ParsingStats stats;
    char error[1] = {'x'};
    CHECK(load_call_records(NULL,&options,&collection,&stats,error,sizeof error) == CALL_ERROR_ARGUMENT);
    CHECK(error[0] == '\0');
    CHECK(load_call_records("",&options,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    CHECK(load_call_records("x",NULL,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    CHECK(load_call_records("x",&options,NULL,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    CHECK(load_call_records("x",&options,&collection,NULL,NULL,0) == CALL_ERROR_ARGUMENT);
    CHECK(load_call_records("x",&options,&collection,&stats,NULL,1) == CALL_ERROR_ARGUMENT);
    bad=options; bad.diagnostic=NULL;
    CHECK(load("normal",&bad,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    bad=options; bad.maximum_row_bytes=0;
    CHECK(load("normal",&bad,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    bad=options; bad.dataset_type=(DatasetType)99;
    CHECK(load("normal",&bad,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    bad=options; bad.attempts_complete=true;
    CHECK(load("normal",&bad,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    bad=options; bad.validation.minimum_signal_dbm=1;
    CHECK(load("normal",&bad,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    bad=options; bad.validation.operators=NULL;
    CHECK(load("normal",&bad,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    bad=options; bad.validation.duration_warning_seconds=NAN;
    CHECK(load("normal",&bad,&collection,&stats,NULL,0) == CALL_ERROR_ARGUMENT);
    ++tests_run;
}

#ifdef CSV_PARSER_TESTING
static void fault_tests(void)
{
    bool completed = false;
    for (size_t failure = 0; failure < 200; ++failure) {
        Diagnostics log = {0};
        CsvLoadOptions options = options_for(&log);
        CallCollection collection = {0};
        ParsingStats stats;
        char error[256];
        CallError result;
        reset_faults();
        fail_allocation = failure;
        result = load("growth", &options, &collection, &stats, error, sizeof error);
        if (result == CALL_OK) {
            CHECK(collection.count == 2500);
            free_call_records(&collection);
            completed = true;
            printf("Allocation fault checks: %zu failure positions\n", failure);
            break;
        }
        CHECK(result == CALL_ERROR_MEMORY && error[0]);
        CHECK(collection.records == NULL && collection.count == 0 && collection.capacity == 0);
        CHECK(stats.file_io_errors == 0);
        ++tests_run;
    }
    CHECK(completed);
    for (size_t failure = 0; failure < 2; ++failure) {
        Diagnostics log = {0};
        CsvLoadOptions options = options_for(&log);
        CallCollection collection = {0};
        ParsingStats stats;
        reset_faults(); fail_read = failure;
        CHECK(load("growth", &options, &collection, &stats, NULL, 0) == CALL_ERROR_IO);
        CHECK(stats.file_io_errors == 1 && collection.records == NULL && collection.count == 0);
        if (failure) CHECK(stats.total_rows > 0 && stats.valid_records > 0);
        ++tests_run;
    }
    {
        Diagnostics log = {0};
        CsvLoadOptions options = options_for(&log);
        CallCollection collection = {0};
        ParsingStats stats;
        reset_faults(); fail_close = true;
        CHECK(load("normal", &options, &collection, &stats, NULL, 0) == CALL_ERROR_IO);
        CHECK(stats.valid_records == 1 && stats.file_io_errors == 1 && collection.records == NULL);
        ++tests_run;
    }
    reset_faults();
}
#endif

int main(void)
{
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) run_case(&cases[i]);
    option_tests();
    argument_tests();
    semantic_tests();
#ifdef CSV_PARSER_TESTING
    fault_tests();
    CHECK(live_allocations == 0);
    puts("PASS: zero outstanding parser allocations after all cleanup paths");
#endif
    printf("PASS: %zu parser cases/check groups\n", tests_run);
    return EXIT_SUCCESS;
}
