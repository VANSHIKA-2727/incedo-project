#include "csv_parser.h"

#include <errno.h>
#include <locale.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Deterministic fault injection for tests only; absent from production builds. */
#ifdef CSV_PARSER_TESTING
extern void *csv_test_realloc(void *, size_t);
extern void *csv_test_calloc(size_t, size_t);
extern void csv_test_free(void *);
extern size_t csv_test_read(void *, size_t, size_t, FILE *);
extern int csv_test_error(FILE *);
extern int csv_test_close(FILE *);
#define CSV_FREE csv_test_free
#define CSV_REALLOC csv_test_realloc
#define CSV_CALLOC csv_test_calloc
#define CSV_READ csv_test_read
#define CSV_ERROR csv_test_error
#define CSV_CLOSE csv_test_close
#else
#define CSV_FREE free
#define CSV_REALLOC realloc
#define CSV_CALLOC calloc
#define CSV_READ fread
#define CSV_ERROR ferror
#define CSV_CLOSE fclose
#endif

#define FIELD_COUNT 12
#define ORIGINAL_FIELDS 11
#define INPUT_BUFFER_SIZE 4096

static const char *const column_names[FIELD_COUNT] = {
    "drop_id", "timestamp", "operator", "calling_number", "called_number",
    "tower_id", "city", "call_duration_before_drop", "drop_reason",
    "signal_strength_dbm", "network_type", "call_status"
};

typedef struct {
    FILE *file;
    unsigned char bytes[INPUT_BUFFER_SIZE];
    size_t position, length;
    int pending;
    bool io_error;
} Reader;

typedef struct {
    char *text;
    size_t used, text_capacity;
    size_t *offsets;
    size_t count, offset_capacity;
    bool malformed, overlong;
} CsvRow;

typedef struct { size_t *slots; size_t capacity; } IdSet;

typedef enum { FIELD_START, UNQUOTED, QUOTED, AFTER_QUOTE, DISCARD } CsvState;

static int reader_get(Reader *reader)
{
    if (reader->pending != EOF) {
        int c = reader->pending;
        reader->pending = EOF;
        return c;
    }
    if (reader->position == reader->length) {
        reader->position = 0;
        reader->length = CSV_READ(reader->bytes, 1, sizeof reader->bytes, reader->file);
        if (CSV_ERROR(reader->file)) reader->io_error = true;
        if (reader->length == 0) return EOF;
    }
    return reader->bytes[reader->position++];
}

/* Geometric growth, checked both before doubling and before multiplication. */
static CallError reserve(void **storage, size_t *capacity, size_t required,
                         size_t element_size)
{
    size_t next = *capacity ? *capacity : 16;
    void *grown;
    if (required <= *capacity) return CALL_OK;
    if (required > SIZE_MAX / element_size) return CALL_ERROR_LIMIT;
    while (next < required) {
        if (next > SIZE_MAX / 2) { next = required; break; }
        next *= 2;
    }
    if (next > SIZE_MAX / element_size) next = required;
    grown = CSV_REALLOC(*storage, next * element_size);
    if (!grown) return CALL_ERROR_MEMORY;
    *storage = grown;
    *capacity = next;
    return CALL_OK;
}

static CallError append_byte(CsvRow *row, char value)
{
    CallError error;
    if (row->malformed || row->overlong) return CALL_OK;
    if (row->used == SIZE_MAX) return CALL_ERROR_LIMIT;
    {
        void *storage = row->text;
        error = reserve(&storage, &row->text_capacity, row->used + 1, 1);
        row->text = storage;
    }
    if (error == CALL_OK) row->text[row->used++] = value;
    return error;
}

static CallError finish_field(CsvRow *row, size_t start)
{
    CallError error;
    if (row->malformed || row->overlong) return CALL_OK;
    if (row->count == SIZE_MAX) return CALL_ERROR_LIMIT;
    {
        void *storage = row->offsets;
        error = reserve(&storage, &row->offset_capacity,
                        row->count + 1, sizeof *row->offsets);
        row->offsets = storage;
    }
    if (error != CALL_OK) return error;
    error = append_byte(row, '\0');
    if (error == CALL_OK) row->offsets[row->count++] = start;
    return error;
}

/* Keep scanning an overlong row without storing further bytes. Quote state is
 * retained so a multiline record is rejected once. Syntax errors resynchronize
 * at the next physical LF/CRLF/CR; subsequent lines are then independent rows. */
static CallError read_row(Reader *reader, size_t limit, CsvRow *row, bool *present)
{
    CsvState state = FIELD_START;
    size_t raw_bytes = 0, start = 0;
    CallError error;
    row->used = row->count = 0;
    row->malformed = row->overlong = false;
    *present = false;
    for (;;) {
        int c = reader_get(reader);
        if (c == EOF) {
            if (reader->io_error) return CALL_ERROR_IO;
            if (!*present) return CALL_OK;
            if (state == QUOTED) row->malformed = true;
            return finish_field(row, start);
        }
        *present = true;
        if ((c == '\n' || c == '\r') && state != QUOTED) {
            if (c == '\r') {
                int next = reader_get(reader);
                if (next != '\n') reader->pending = next;
                if (reader->io_error) return CALL_ERROR_IO;
            }
            return finish_field(row, start);
        }
        if (raw_bytes == limit) row->overlong = true;
        else ++raw_bytes;
        if (c == '\0') { row->malformed = true; state = DISCARD; }
        if (state == DISCARD) continue;
        switch (state) {
        case FIELD_START:
            if (c == '"') state = QUOTED;
            else if (c == ',') {
                error = finish_field(row, start);
                if (error != CALL_OK) return error;
                start = row->used;
            } else {
                state = UNQUOTED;
                error = append_byte(row, (char)c);
                if (error != CALL_OK) return error;
            }
            break;
        case UNQUOTED:
            if (c == ',') {
                error = finish_field(row, start);
                if (error != CALL_OK) return error;
                start = row->used;
                state = FIELD_START;
            } else if (c == '"') {
                row->malformed = true;
                state = DISCARD;
            } else {
                error = append_byte(row, (char)c);
                if (error != CALL_OK) return error;
            }
            break;
        case QUOTED:
            if (c == '"') state = AFTER_QUOTE;
            else {
                error = append_byte(row, (char)c);
                if (error != CALL_OK) return error;
            }
            break;
        case AFTER_QUOTE:
            if (c == '"') {
                error = append_byte(row, '"');
                if (error != CALL_OK) return error;
                state = QUOTED;
            } else if (c == ',') {
                error = finish_field(row, start);
                if (error != CALL_OK) return error;
                start = row->used;
                state = FIELD_START;
            } else { row->malformed = true; state = DISCARD; }
            break;
        case DISCARD: break;
        }
    }
}

static void add_issue(ValidationResult *result, ValidationSeverity severity,
                      ValidationCode code, const char *field, const char *message)
{
    ++result->issue_count;
    if (severity > result->severity || result->code == ISSUE_NONE) {
        result->severity = severity;
        result->code = code;
        (void)snprintf(result->field, sizeof result->field, "%s", field);
        (void)snprintf(result->message, sizeof result->message, "%s", message);
    }
}

static bool nonblank(const char *value)
{
    for (; *value; ++value)
        if (*value != ' ' && *value != '\t' && *value != '\r' && *value != '\n' &&
            *value != '\v' && *value != '\f') return true;
    return false;
}

/* Deliberately stricter than strtod: decimal only, no whitespace, NaN, infinity,
 * hex or trailing junk. Import requires decimal-point locale "." (checked once). */
static bool parse_number(const char *text, double *out)
{
    const char *p = text;
    size_t digits = 0;
    char *end;
    double value;
    if (*p == '+' || *p == '-') ++p;
    while (*p >= '0' && *p <= '9') { ++digits; ++p; }
    if (*p == '.') {
        ++p;
        while (*p >= '0' && *p <= '9') { ++digits; ++p; }
    }
    if (!digits) return false;
    if (*p == 'e' || *p == 'E') {
        ++p;
        if (*p == '+' || *p == '-') ++p;
        if (*p < '0' || *p > '9') return false;
        while (*p >= '0' && *p <= '9') ++p;
    }
    if (*p) return false;
    errno = 0;
    value = strtod(text, &end);
    if (errno == ERANGE || *end || !isfinite(value)) return false;
    *out = value;
    return true;
}

static CallError map_header(const CsvRow *row, const CsvLoadOptions *options,
                            size_t map[FIELD_COUNT])
{
    size_t required = options->dataset_type == DATASET_DROPPED_ONLY ?
                      ORIGINAL_FIELDS : FIELD_COUNT;
    ValidationResult warning = {0};
    for (size_t j = 0; j < FIELD_COUNT; ++j) map[j] = SIZE_MAX;
    if (row->malformed || row->overlong) return CALL_ERROR_SCHEMA;
    for (size_t i = 0; i < row->count; ++i) {
        const char *name = row->text + row->offsets[i];
        size_t j;
        for (j = 0; j < required; ++j) {
            if (strcmp(name, column_names[j]) == 0) {
                if (map[j] != SIZE_MAX) return CALL_ERROR_SCHEMA;
                map[j] = i;
                break;
            }
        }
        if (j == required) {
            /* A status column must never silently override original provenance. */
            if (strcmp(name, "call_status") == 0 || !options->allow_extra_columns)
                return CALL_ERROR_SCHEMA;
            add_issue(&warning, VALIDATION_WARNING, ISSUE_CATEGORY, "header",
                      "Unrecognized header column ignored");
        }
    }
    for (size_t j = 0; j < required; ++j)
        if (map[j] == SIZE_MAX) return CALL_ERROR_SCHEMA;
    if (warning.issue_count)
        options->diagnostic(0, &warning, options->diagnostic_context);
    return CALL_OK;
}

static ValidationResult convert_row(const CsvRow *row, const size_t map[FIELD_COUNT],
                                     DatasetType type, CallRecord *record,
                                     bool *missing)
{
    ValidationResult result = {0};
    const char *values[FIELD_COUNT] = {0};
    char *destinations[ORIGINAL_FIELDS] = {
        record->call_id, record->timestamp, record->operator_name,
        record->calling_number, record->called_number, record->tower_id,
        record->city, NULL, record->drop_reason, NULL, record->network_type
    };
    const size_t capacities[ORIGINAL_FIELDS] = {
        sizeof record->call_id, sizeof record->timestamp, sizeof record->operator_name,
        sizeof record->calling_number, sizeof record->called_number, sizeof record->tower_id,
        sizeof record->city, 0, sizeof record->drop_reason, 0, sizeof record->network_type
    };
    *missing = false;
    record->call_status = DROPPED;
    for (size_t i = 0; i < ORIGINAL_FIELDS; ++i)
        values[i] = row->text + row->offsets[map[i]];
    if (type == DATASET_SYNTHETIC_ATTEMPTS) {
        values[11] = row->text + row->offsets[map[11]];
        if (strcmp(values[11], "SUCCESS") == 0) record->call_status = SUCCESS;
        else if (strcmp(values[11], "FAILED") == 0) record->call_status = FAILED;
        else if (strcmp(values[11], "DROPPED") != 0) {
            if (!nonblank(values[11])) *missing = true;
            add_issue(&result, VALIDATION_INVALID,
                      *missing ? ISSUE_REQUIRED : ISSUE_STATUS, column_names[11],
                      "Missing or unrecognized call status");
        }
    }
    for (size_t i = 0; i < ORIGINAL_FIELDS; ++i) {
        bool required = i != 8 || record->call_status == DROPPED;
        if (required && !nonblank(values[i])) {
            *missing = true;
            add_issue(&result, VALIDATION_INVALID, ISSUE_REQUIRED, column_names[i],
                      "Required field is empty or whitespace-only");
            continue;
        }
        if (destinations[i]) {
            size_t length = strlen(values[i]);
            if (length >= capacities[i]) {
                add_issue(&result, VALIDATION_INVALID, ISSUE_TOO_LONG, column_names[i],
                          "Field exceeds its documented byte capacity");
            } else memcpy(destinations[i], values[i], length + 1);
        } else {
            double *target = i == 7 ? &record->duration_seconds : &record->signal_strength_dbm;
            if (!parse_number(values[i], target))
                add_issue(&result, VALIDATION_INVALID, ISSUE_NUMBER, column_names[i],
                          "Expected a finite in-range decimal number");
            else if (i == 7 && *target < 0)
                add_issue(&result, VALIDATION_INVALID, ISSUE_DURATION, column_names[i],
                          "Duration cannot be negative");
        }
    }
    return result;
}

static size_t id_hash(const char *key)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (; *key; ++key) { hash ^= (unsigned char)*key; hash *= UINT64_C(1099511628211); }
    return (size_t)hash;
}

/* Slots store indices+1, not record pointers, so realloc cannot invalidate them. */
static size_t id_slot(const IdSet *set, const CallCollection *collection, const char *key)
{
    size_t slot = id_hash(key) & (set->capacity - 1);
    while (set->slots[slot] &&
           strcmp(collection->records[set->slots[slot] - 1].call_id, key) != 0)
        slot = (slot + 1) & (set->capacity - 1);
    return slot;
}

static CallError reserve_ids(IdSet *set, const CallCollection *collection)
{
    IdSet grown = {0};
    if (set->capacity && collection->count < set->capacity / 2) return CALL_OK;
    if (set->capacity > SIZE_MAX / 2) return CALL_ERROR_LIMIT;
    grown.capacity = set->capacity ? set->capacity * 2 : 1024;
    if (grown.capacity > SIZE_MAX / sizeof *grown.slots) return CALL_ERROR_LIMIT;
    grown.slots = CSV_CALLOC(grown.capacity, sizeof *grown.slots);
    if (!grown.slots) return CALL_ERROR_MEMORY;
    for (size_t i = 0; i < collection->count; ++i)
        grown.slots[id_slot(&grown, collection, collection->records[i].call_id)] = i + 1;
    CSV_FREE(set->slots);
    *set = grown;
    return CALL_OK;
}

CsvLoadOptions call_csv_defaults(void)
{
    CsvLoadOptions options = {0};
    options.allow_extra_columns = true;
    options.maximum_row_bytes = 1024 * 1024;
    options.validation = call_validation_defaults();
    return options;
}

void free_call_records(CallCollection *collection)
{
    if (collection) {
        CSV_FREE(collection->records);
        *collection = (CallCollection){0};
    }
}

static bool valid_config(const ValidationConfig *config)
{
    if (!isfinite(config->minimum_signal_dbm) || !isfinite(config->maximum_signal_dbm) ||
        config->minimum_signal_dbm > config->maximum_signal_dbm ||
        !isfinite(config->duration_warning_seconds) || config->duration_warning_seconds < 0)
        return false;
    if ((!config->operators && config->operator_count) ||
        (!config->networks && config->network_count) ||
        (!config->drop_reasons && config->drop_reason_count)) return false;
    for (size_t i = 0; i < config->operator_count; ++i) if (!config->operators[i]) return false;
    for (size_t i = 0; i < config->network_count; ++i) if (!config->networks[i]) return false;
    for (size_t i = 0; i < config->drop_reason_count; ++i) if (!config->drop_reasons[i]) return false;
    return true;
}

static const char *error_description(CallError error)
{
    switch (error) {
    case CALL_ERROR_IO: return "Cannot open, read or close input file";
    case CALL_ERROR_MEMORY: return "Unable to allocate import storage";
    case CALL_ERROR_SCHEMA: return "Empty, malformed or incompatible CSV header";
    case CALL_ERROR_LIMIT: return "Import storage or row counter exceeds size limit";
    case CALL_ERROR_ARGUMENT: return "Invalid import arguments or numeric locale";
    default: return "CSV import failed";
    }
}

CallError load_call_records(const char *filename, const CsvLoadOptions *options,
                            CallCollection *out, ParsingStats *stats,
                            char *error, size_t error_capacity)
{
    Reader reader = {0};
    CsvRow row = {0};
    IdSet ids = {0};
    CallCollection collection = {0};
    CallError status = CALL_OK;
    size_t map[FIELD_COUNT], header_count = 0;
    bool present;
    reader.pending = EOF;
    if (error && error_capacity) error[0] = '\0';
    if (stats) *stats = (ParsingStats){0};
    if (!filename || !*filename || !options || !out || !stats ||
        (!error && error_capacity) || out->records || out->count || out->capacity ||
        !options->diagnostic || !options->maximum_row_bytes ||
        (options->dataset_type != DATASET_DROPPED_ONLY &&
         options->dataset_type != DATASET_SYNTHETIC_ATTEMPTS) ||
        (options->dataset_type == DATASET_DROPPED_ONLY && options->attempts_complete) ||
        !valid_config(&options->validation) || strcmp(localeconv()->decimal_point, ".") != 0) {
        status = CALL_ERROR_ARGUMENT;
        goto cleanup;
    }
    reader.file = fopen(filename, "rb");
    if (!reader.file) { status = CALL_ERROR_IO; goto cleanup; }
    /* Prime the buffer once. BOM removal is strictly at byte offset zero. */
    reader.length = CSV_READ(reader.bytes, 1, sizeof reader.bytes, reader.file);
    if (CSV_ERROR(reader.file)) { status = CALL_ERROR_IO; goto cleanup; }
    if (reader.length >= 3 && reader.bytes[0] == 0xef && reader.bytes[1] == 0xbb &&
        reader.bytes[2] == 0xbf) reader.position = 3;
    status = read_row(&reader, options->maximum_row_bytes, &row, &present);
    if (status != CALL_OK) goto cleanup;
    if (!present) { status = CALL_ERROR_SCHEMA; goto cleanup; }
    status = map_header(&row, options, map);
    if (status != CALL_OK) goto cleanup;
    header_count = row.count;
    collection.dataset_type = options->dataset_type;
    collection.attempts_complete = options->attempts_complete;
    for (;;) {
        ValidationResult diagnostic = {0};
        CallRecord record = {0};
        bool missing = false;
        status = read_row(&reader, options->maximum_row_bytes, &row, &present);
        if (status != CALL_OK) goto cleanup;
        if (!present) break;
        if (stats->total_rows == SIZE_MAX) { status = CALL_ERROR_LIMIT; goto cleanup; }
        ++stats->total_rows;
        if (row.malformed || (!row.overlong && row.count != header_count)) {
            ++stats->malformed_records;
            add_issue(&diagnostic, VALIDATION_INVALID, ISSUE_CSV, "row",
                      "Malformed CSV syntax or unexpected column count");
        }
        if (row.overlong)
            add_issue(&diagnostic, VALIDATION_INVALID, ISSUE_TOO_LONG, "row",
                      "Logical CSV row exceeds configured byte limit");
        if (!diagnostic.issue_count)
            diagnostic = convert_row(&row, map, options->dataset_type, &record, &missing);
        if (diagnostic.severity != VALIDATION_INVALID)
            diagnostic = validate_call_record(&record, &options->validation);
        if (missing) ++stats->missing_required_fields;
        if (diagnostic.severity != VALIDATION_INVALID && ids.capacity &&
            ids.slots[id_slot(&ids, &collection, record.call_id)]) {
            ++stats->duplicate_ids;
            add_issue(&diagnostic, VALIDATION_INVALID, ISSUE_DUPLICATE, "drop_id",
                      "Identifier duplicates a previously accepted record");
        }
        if (diagnostic.severity == VALIDATION_INVALID) {
            ++stats->invalid_records;
            collection.attempts_complete = false;
            options->diagnostic(stats->total_rows, &diagnostic, options->diagnostic_context);
            continue;
        }
        status = reserve_ids(&ids, &collection);
        if (status != CALL_OK) goto cleanup;
        if (collection.count == SIZE_MAX) { status = CALL_ERROR_LIMIT; goto cleanup; }
        /* Use a temporary void pointer: casting CallRecord** to void** violates
         * C aliasing rules if reserve writes through it. */
        {
            void *storage = collection.records;
            status = reserve(&storage, &collection.capacity, collection.count + 1,
                             sizeof *collection.records);
            collection.records = storage;
        }
        if (status != CALL_OK) goto cleanup;
        collection.records[collection.count] = record;
        ids.slots[id_slot(&ids, &collection, record.call_id)] = collection.count + 1;
        ++collection.count;
        ++stats->valid_records;
        if (diagnostic.severity == VALIDATION_WARNING) {
            ++stats->warning_records;
            options->diagnostic(stats->total_rows, &diagnostic, options->diagnostic_context);
        }
    }
cleanup:
    {
        bool io_failure = status == CALL_ERROR_IO;
        if (reader.file && CSV_CLOSE(reader.file) != 0) {
            io_failure = true;
            if (status == CALL_OK) status = CALL_ERROR_IO;
        }
        if (io_failure && stats) ++stats->file_io_errors;
    }
    CSV_FREE(row.text);
    CSV_FREE(row.offsets);
    CSV_FREE(ids.slots);
    if (status == CALL_OK) {
        collection.parsing = *stats;
        *out = collection;
    } else {
        free_call_records(&collection);
        if (error && error_capacity)
            (void)snprintf(error, error_capacity, "%s", error_description(status));
    }
    return status;
}
