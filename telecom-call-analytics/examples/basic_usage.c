#include "csv_parser.h"
#include "call_analytics.h"
#include <stdio.h>

/* A small default dropped-only client. Use the CLI for mixed-status mode options. */
static void diagnostic(size_t row, const ValidationResult *result, void *context)
{
    size_t *count = context;
    if ((*count)++ < 5)
        fprintf(stderr, "row %zu: %s\n", row, result->message);
}
static void show_metric(const char *label, CallMetric metric)
{
    printf("%s: ", label);
    if (metric.available) printf("%.6f\n", metric.value);
    else puts("unavailable");
}
int main(int argc, char **argv)
{
    CsvLoadOptions options = call_csv_defaults();
    CallCollection collection = {0};
    AnalyticsSummary summary = {0};
    ParsingStats stats;
    char error[CALL_MESSAGE_CAPACITY];
    size_t diagnostics = 0;
    int status = 3;
    if (argc != 2) {
        fputs("Usage: basic_usage compatible-dropped-only.csv\n", stderr);
        return 2;
    }
    options.diagnostic = diagnostic;
    options.diagnostic_context = &diagnostics;
    if (load_call_records(argv[1], &options, &collection, &stats, error, sizeof error) != CALL_OK) {
        fprintf(stderr, "Import failed: %s\n", error);
        goto cleanup;
    }
    if (generate_analytics_summary(&collection, &summary) != CALL_OK) {
        fputs("Analytics failed\n", stderr);
        status = 4;
        goto cleanup;
    }
    printf("Accepted: %zu; rejected: %zu\n", collection.count, stats.invalid_records);
    printf("Observed: SUCCESS=%zu DROPPED=%zu FAILED=%zu\n",
           summary.successful_calls, summary.dropped_calls, summary.failed_calls);
    show_metric("Duration before drop (seconds)", summary.average_duration_before_drop);
    show_metric("Mean reported dBm", summary.average_signal_strength);
    show_metric("Drop rate (percent)", summary.drop_rate);
    status = (stats.invalid_records || diagnostics) ? 6 : 0;
    if (fflush(stdout) != 0 || ferror(stdout)) status = 5;
    if (fclose(stdout) != 0) status = 5;
cleanup:
    free_analytics_summary(&summary);
    free_call_records(&collection);
    return status;
}
