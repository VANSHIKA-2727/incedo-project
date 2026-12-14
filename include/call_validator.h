#ifndef CALL_VALIDATOR_H
#define CALL_VALIDATOR_H
#include "call_types.h"

/* Borrowed allowlists and strings; caller keeps them alive during validation.
 * Unknown categories warn by default; required empty strings always invalidate.
 * Signal outside configured bounds warns; negative/nonfinite duration invalidates. */
typedef struct {
    double minimum_signal_dbm, maximum_signal_dbm;
    double duration_warning_seconds;
    bool reject_unknown_categories;
    const char *const *operators; size_t operator_count;
    const char *const *networks; size_t network_count;
    const char *const *drop_reasons; size_t drop_reason_count;
} ValidationConfig;
/* Implemented configuration factory; static-lifetime category lists. */
ValidationConfig call_validation_defaults(void);
/* Implemented, allocation-free and non-mutating. Checks NUL termination within capacities before reading strings.
 * NULL arguments produce VALIDATION_INVALID / ISSUE_REQUIRED.
 * Strict Gregorian YYYY-MM-DD HH:MM:SS, no timezone conversion or leap seconds.
 * Threshold bounds are inclusive; exceeding them warns. Unknown categories
 * warn unless reject_unknown_categories. Non-dropped reasons are optional but
 * nonblank reasons warn (and still undergo category policy).
 * Dataset provenance and duplicate IDs are enforced by the importer: this
 * record-only API has no dataset-type argument. Diagnostics contain fixed text
 * and field names only, never source values. All strings are termination-checked. */
ValidationResult validate_call_record(const CallRecord *record,
                                      const ValidationConfig *config);
#endif
