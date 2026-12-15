#ifndef CSV_PARSER_H
#define CSV_PARSER_H
#include "call_validator.h"

/* Callback receives every rejected row and every accepted row with warnings.
 * row is a 1-based logical data-row index (header excluded). Diagnostic pointer
 * is borrowed for this invocation only. context is caller-owned. No raw phones. */
typedef void (*CallDiagnosticCallback)(size_t row,
                                      const ValidationResult *diagnostic,
                                      void *context);
typedef struct {
    DatasetType dataset_type;
    bool attempts_complete; /* Allowed only for synthetic attempts. */
    bool allow_extra_columns; /* If true ignore them with a diagnostic warning. */
    size_t maximum_row_bytes; /* Positive hard bound for one logical CSV row. */
    ValidationConfig validation; /* Applied after structural conversion. */
    CallDiagnosticCallback diagnostic; /* Required: prevents silent rejection. */
    void *diagnostic_context;
} CsvLoadOptions;
/* Defaults: dropped-only, incomplete, extra columns accepted with warning,
 * 1 MiB row limit, default validation. Caller must supply diagnostic callback. */
CsvLoadOptions call_csv_defaults(void);
/* Header-mapped streaming CSV, UTF-8 BOM, LF/CRLF, escaped quotes and multiline
 * quoted fields. Schema failures are fatal. Bad rows are counted and diagnosed;
 * recoverable rows continue. Unterminated quoted EOF rejects the final row.
 * Duplicate IDs: first accepted ID wins, later occurrences rejected.
 * out must be zero-initialized and empty. filename/options are borrowed.
 * Structural conversion is followed by semantic validation and then duplicate
 * handling. Valid/warning records are accepted; invalid records are diagnosed.
 * warning_records counts accepted warning rows only (not rejected duplicates).
 * LC_NUMERIC must use decimal point "."; importer never changes global locale.
 * Success transfers owned records to out, even if some/all rows are rejected.
 * Fatal import failure leaves out empty, returns partial stats and a bounded error
 * message. stats required; error may be NULL iff error_capacity=0.
 * Invalid nonempty out is rejected without modifying its owned data. All input/
 * output objects and the error buffer must be distinct, nonoverlapping storage.
 * No source writes. Synthetic schema adds call_status; original assigns DROPPED.
 * Original mode rejects a call_status column to prevent accidental mixing.
 * Any rejected row disables attempts_complete in the resulting collection.
 * Blank rows reject; CR alone is accepted as a line ending. Malformed quote or
 * NUL syntax drains to the next physical line ending. Unterminated quotes consume
 * through EOF. Oversize rows retain quote state while discarding stored bytes.
 * Malformed syntax/column counts and semantic-conversion failures are distinct.
 * stats.file_io_errors is 0 or 1 per import; other stats describe completed rows
 * on abort. A partially read row is not counted. Callback row=0 means header. */
CallError load_call_records(const char *filename, const CsvLoadOptions *options,
                            CallCollection *out, ParsingStats *stats,
                            char *error, size_t error_capacity);
/* Accepts NULL; frees records and resets the entire collection; repeat-safe. */
void free_call_records(CallCollection *collection);
#endif
