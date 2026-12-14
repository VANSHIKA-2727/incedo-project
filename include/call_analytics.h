#ifndef CALL_ANALYTICS_H
#define CALL_ANALYTICS_H
#include "call_types.h"

/* Read-only APIs. Scalar counts return 0 and set errno=EINVAL on invalid input;
 * metrics return unavailable and errno=EINVAL. Success clears errno. NULL is
 * invalid for scalar APIs. Prefer checked summary API when zero/error matters.
 * All check readable collection metadata/records, status, bounded strings,
 * numeric values and existing semantic validation. Arbitrary bad pointers cannot
 * be checked in C. count/capacity must describe accessible caller-owned storage. */
size_t calculate_total_calls(const CallCollection *collection);
size_t count_successful_calls(const CallCollection *collection);
size_t count_failed_calls(const CallCollection *collection);
size_t count_dropped_calls(const CallCollection *collection);
CallMetric calculate_call_drop_rate(const CallCollection *collection);
CallMetric calculate_success_rate(const CallCollection *collection);
CallMetric calculate_failure_rate(const CallCollection *collection);
/* All-status mean duration retained for compatibility; prefer summary's
 * status-specific durations when interpreting mixed-status input. */
CallMetric calculate_average_call_duration(const CallCollection *collection);
CallMetric calculate_average_signal_strength(const CallCollection *collection);
/* Checked APIs return ARGUMENT for NULL/bad metadata/output/dimension, DATA for
 * invalid records/provenance, LIMIT for impossible storage sizes, MEMORY for
 * allocation failure. Empty is valid. out must be zero-init/empty. Nonempty out
 * is rejected unchanged. On other errors out is zero and partial storage freed.
 * Output/input storage must not overlap. No sorting/mutation of source records.
 * GROUP_DROP_REASON/HOUR/DATE/REASON_NETWORK include DROPPED only. Others include
 * all accepted calls. All rates need explicit synthetic completeness, no import
 * failures/rejections/missing rows, and positive denominator. Drop reason and
 * temporal tables never expose attempt rates (their denominator is incidents).
 * Sorting: dropped count descending then full identity tuple bytewise ascending.
 * Top-K is items[0..min(K,count)); the full table remains owned by caller. */
CallError analyse_calls_by(const CallCollection *collection,
                           GroupDimension dimension, StatisticsTable *out);
CallError generate_analytics_summary(const CallCollection *collection,
                                     AnalyticsSummary *out);
/* NULL/repeated cleanup safe. Owning outputs must not be shallow-copied. */
void free_statistics_table(StatisticsTable *table);
void free_analytics_summary(AnalyticsSummary *summary);
#endif
