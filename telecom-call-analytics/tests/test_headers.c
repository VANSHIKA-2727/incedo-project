#include "call_types.h"
#include "csv_parser.h"
#include "call_validator.h"
#include "call_analytics.h"
#include "call_report.h"
/* Repeated includes also exercise include guards. */
#include "call_types.h"
#include "csv_parser.h"
#include <assert.h>
#include <stdio.h>

_Static_assert(SUCCESS == 0, "SUCCESS ABI");
_Static_assert(DROPPED == 1, "DROPPED ABI");
_Static_assert(FAILED == 2, "FAILED ABI");
_Static_assert(CALL_TIMESTAMP_CAPACITY == 20, "timestamp with NUL");
int main(void)
{
    CallRecord record = {0};
    CallCollection collection = {0};
    AnalyticsSummary summary = {0};
    ValidationResult result = {0};
    ParsingStats stats = {0};
    StatisticsTable groups = {0};
    CsvLoadOptions options = {0};
    OperatorStatistics operator_stats = {0};
    CityStatistics city = {0};
    TowerStatistics tower = {0};
    NetworkStatistics network = {0};
    DropReasonStatistics reason = {0};
    record.call_status = DROPPED;
    assert(record.call_status == DROPPED && record.call_id[0] == '\0');
    assert(record.duration_seconds == 0 && record.signal_strength_dbm == 0);
    assert(collection.records == NULL && collection.count == 0);
    assert(collection.capacity == 0 && !collection.attempts_complete);
    assert(collection.dataset_type == DATASET_DROPPED_ONLY);
    assert(!summary.success_rate.available && !summary.drop_rate.available);
    assert(summary.operators.items == NULL && summary.towers.count == 0);
    assert(result.severity == VALIDATION_VALID && result.issue_count == 0);
    assert(stats.total_rows == 0 && stats.invalid_records == 0);
    assert(groups.items == NULL && groups.count == 0);
    assert(options.diagnostic == NULL && !options.attempts_complete);
    assert(operator_stats.key[0] == '\0' && city.total_calls == 0);
    assert(tower.dropped_calls == 0 && network.failed_calls == 0);
    assert(reason.successful_calls == 0);
    puts("PASS: enum values, structure initialization, empty collection, header compatibility");
    return 0;
}
