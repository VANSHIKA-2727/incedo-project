#ifndef CALL_REPORT_H
#define CALL_REPORT_H
#include <stdio.h>
#include "call_types.h"

typedef enum { REPORT_TERMINAL = 0, REPORT_CSV, REPORT_JSON } ReportFormat;
#define CALL_REPORT_CSV_TABLES 12
/* csv_table=0: overall; 1..11: GroupDimension+1. top_k affects terminal only.
 * All options are borrowed. Neither report function allocates heap memory. */
typedef struct { size_t top_k; size_t csv_table; } CallReportOptions;
CallReportOptions call_report_defaults(void);
/* Static filename stem; NULL for an out-of-range table. No ownership transfer. */
const char *call_report_table_name(size_t csv_table);
/* Borrows stream, filename and self-contained validated summary. Filename is
 * reduced to its basename. Never closes/flushes the caller stream; caller must
 * check fflush/fclose for delayed failures. No global locale changes. Locale's
 * decimal separator is normalized to '.'; do not change locale concurrently.
 * UTF-8 validated before any output, unsupported text -> CALL_ERROR_DATA.
 * JSON canonical/full; CSV selects one table, never truncates; terminal top-K.
 * Fixed text only in errors; source phone fields are not accepted by this API.
 * ARGUMENT: NULL/format/options; DATA: inconsistent summary, invalid UTF-8 or
 * nonfinite metrics; LIMIT: formatting/storage bounds; IO: write errors. On IO
 * output may be partial. Source/summary are never mutated. Arbitrary invalid
 * FILE pointers/storage cannot be safely validated in C. */
CallError write_call_report_with_options(FILE *destination, ReportFormat format,
                            const char *dataset_filename, const AnalyticsSummary *summary,
                            const CallReportOptions *options);
/* Compatible wrapper: terminal top 10; CSV overall table; complete JSON. */
CallError write_call_report(FILE *destination, ReportFormat format,
                            const char *dataset_filename, const AnalyticsSummary *summary);
#endif
