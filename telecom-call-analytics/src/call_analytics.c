#include "call_analytics.h"
#include "call_validator.h"
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef CALL_ANALYTICS_TESTING
extern void *analytics_test_realloc(void *, size_t);
extern void analytics_test_free(void *);
#define A_REALLOC analytics_test_realloc
#define A_FREE analytics_test_free
#else
#define A_REALLOC realloc
#define A_FREE free
#endif

typedef struct {
    const CallRecord *record;
    const char *parts[4];
    size_t lengths[4], count;
} KeyRecord;

typedef struct {
    size_t success, dropped, failed;
    MeasurementStatistics duration, by_status[3], signal;
} Totals;

static CallError check_collection(const CallCollection *c)
{
    ValidationConfig config = call_validation_defaults();
    if (!c || c->count > c->capacity || (c->capacity && !c->records) ||
        (c->dataset_type != DATASET_DROPPED_ONLY && c->dataset_type != DATASET_SYNTHETIC_ATTEMPTS))
        return CALL_ERROR_ARGUMENT;
    if (c->capacity > SIZE_MAX / sizeof *c->records) return CALL_ERROR_LIMIT;
    if (c->dataset_type == DATASET_DROPPED_ONLY && c->attempts_complete) return CALL_ERROR_DATA;
    for (size_t i = 0; i < c->count; ++i) {
        const CallRecord *r = &c->records[i];
        if (validate_call_record(r,&config).severity == VALIDATION_INVALID ||
            (c->dataset_type == DATASET_DROPPED_ONLY && r->call_status != DROPPED))
            return CALL_ERROR_DATA;
    }
    return CALL_OK;
}
static bool eligible(const CallCollection *c)
{
    const ParsingStats *p = &c->parsing;
    return c->dataset_type == DATASET_SYNTHETIC_ATTEMPTS && c->attempts_complete &&
        c->count > 0 && !p->invalid_records && !p->malformed_records &&
        !p->missing_required_fields && !p->duplicate_ids && !p->file_io_errors &&
        (!p->total_rows || p->total_rows == c->count) &&
        (!p->valid_records || p->valid_records == c->count);
}
static CallMetric metric(double value) { return (CallMetric){true,value}; }
static CallMetric percent(size_t numerator, size_t denominator, bool allowed)
{
    return allowed && denominator ? metric(((double)numerator/(double)denominator)*100.0) : (CallMetric){0};
}
/* Same-sign subtraction cannot overflow. Opposite-sign weighted terms cannot
 * overflow on addition. No unbounded sum, or DBL_MAX - (-DBL_MAX), is formed. */
static void measure(MeasurementStatistics *m, double value)
{
    double previous = m->mean.value;
    ++m->observations;
    if (m->observations == 1) {
        m->minimum = m->maximum = m->mean = metric(value);
        return;
    }
    if (value < m->minimum.value) m->minimum.value = value;
    if (value > m->maximum.value) m->maximum.value = value;
    if (signbit(value) == signbit(previous))
        m->mean.value = previous + (value - previous)/(double)m->observations;
    else m->mean.value = previous * ((double)(m->observations-1)/(double)m->observations)
                        + value/(double)m->observations;
}
static Totals totals(const CallCollection *c)
{
    Totals t = {0};
    for (size_t i = 0; i < c->count; ++i) {
        const CallRecord *r = &c->records[i];
        if (r->call_status == SUCCESS) ++t.success;
        else if (r->call_status == DROPPED) ++t.dropped;
        else ++t.failed;
        measure(&t.duration,r->duration_seconds);
        measure(&t.by_status[r->call_status],r->duration_seconds);
        measure(&t.signal,r->signal_strength_dbm);
    }
    return t;
}
static bool scalar_check(const CallCollection *c)
{
    CallError error = check_collection(c);
    errno = error == CALL_OK ? 0 : EINVAL;
    return error == CALL_OK;
}
size_t calculate_total_calls(const CallCollection *c)
{ return scalar_check(c) ? c->count : 0; }
size_t count_successful_calls(const CallCollection *c)
{ return scalar_check(c) ? totals(c).success : 0; }
size_t count_dropped_calls(const CallCollection *c)
{ return scalar_check(c) ? totals(c).dropped : 0; }
size_t count_failed_calls(const CallCollection *c)
{ return scalar_check(c) ? totals(c).failed : 0; }
CallMetric calculate_success_rate(const CallCollection *c)
{ return scalar_check(c) ? percent(totals(c).success,c->count,eligible(c)) : (CallMetric){0}; }
CallMetric calculate_call_drop_rate(const CallCollection *c)
{ return scalar_check(c) ? percent(totals(c).dropped,c->count,eligible(c)) : (CallMetric){0}; }
CallMetric calculate_failure_rate(const CallCollection *c)
{ return scalar_check(c) ? percent(totals(c).failed,c->count,eligible(c)) : (CallMetric){0}; }
CallMetric calculate_average_call_duration(const CallCollection *c)
{ return scalar_check(c) ? totals(c).duration.mean : (CallMetric){0}; }
CallMetric calculate_average_signal_strength(const CallCollection *c)
{ return scalar_check(c) ? totals(c).signal.mean : (CallMetric){0}; }

static bool incident_only(GroupDimension d)
{
    return d == GROUP_DROP_REASON || d == GROUP_HOUR || d == GROUP_DATE || d == GROUP_REASON_NETWORK;
}
static void add_part(KeyRecord *k, const char *text, size_t length)
{
    k->parts[k->count]=text; k->lengths[k->count++]=length;
}
static KeyRecord make_key(const CallRecord *r, GroupDimension d)
{
    KeyRecord k = {0}; k.record=r;
    switch (d) {
    case GROUP_OPERATOR: case GROUP_OPERATOR_CITY: case GROUP_OPERATOR_NETWORK:
        add_part(&k,r->operator_name,strlen(r->operator_name)); break;
    case GROUP_CITY: add_part(&k,r->city,strlen(r->city)); break;
    case GROUP_TOWER: case GROUP_TOWER_NETWORK:
        add_part(&k,r->tower_id,strlen(r->tower_id));
        add_part(&k,r->operator_name,strlen(r->operator_name));
        add_part(&k,r->city,strlen(r->city)); break;
    case GROUP_NETWORK: add_part(&k,r->network_type,strlen(r->network_type)); break;
    case GROUP_DROP_REASON: case GROUP_REASON_NETWORK:
        add_part(&k,r->drop_reason,strlen(r->drop_reason)); break;
    case GROUP_HOUR: add_part(&k,r->timestamp+11,2); break;
    case GROUP_DATE: add_part(&k,r->timestamp,10); break;
    }
    if (d == GROUP_OPERATOR_CITY) add_part(&k,r->city,strlen(r->city));
    if (d == GROUP_OPERATOR_NETWORK || d == GROUP_TOWER_NETWORK || d == GROUP_REASON_NETWORK)
        add_part(&k,r->network_type,strlen(r->network_type));
    return k;
}
static int compare_key(const void *left, const void *right)
{
    const KeyRecord *a=left, *b=right;
    for (size_t i=0; i<a->count && i<b->count; ++i) {
        size_t n=a->lengths[i]<b->lengths[i]?a->lengths[i]:b->lengths[i];
        int order=memcmp(a->parts[i],b->parts[i],n);
        if (order) return order;
        if (a->lengths[i]!=b->lengths[i]) return a->lengths[i]<b->lengths[i]?-1:1;
    }
    if (a->count != b->count) return a->count < b->count ? -1 : 1;
    return 0;
}
/* Equal identities accumulate in source-array order, independent of qsort's
 * unspecified stability. All record pointers refer to the same source array. */
static int compare_key_order(const void *left, const void *right)
{
    const KeyRecord *a=left,*b=right;
    int order=compare_key(a,b);
    if(order) return order;
    return a->record<b->record?-1:a->record>b->record?1:0;
}

static int compare_rank(const void *left, const void *right)
{
    const GroupStatistics *a=left,*b=right;
    if (a->dropped_calls!=b->dropped_calls) return a->dropped_calls>b->dropped_calls?-1:1;
    for (size_t i=0; i<a->part_count && i<b->part_count; ++i) {
        int order=strcmp(a->parts[i],b->parts[i]); if(order) return order;
    }
    return a->part_count<b->part_count?-1:a->part_count>b->part_count?1:0;
}
static void accumulate_group(GroupStatistics *g, const CallRecord *r)
{
    ++g->total_calls;
    if (r->call_status == SUCCESS) ++g->successful_calls;
    else if (r->call_status == DROPPED) { ++g->dropped_calls; measure(&g->duration_before_drop,r->duration_seconds); }
    else ++g->failed_calls;
    measure(&g->duration,r->duration_seconds); measure(&g->signal,r->signal_strength_dbm);
}
/* Sort/reduce borrowed key references; allocate only observed groups, no Cartesian
 * product. Each record is visited a constant number of times per dimension. */
static CallError group(const CallCollection *c, GroupDimension d, size_t all_drops,
                       StatisticsTable *out)
{
    KeyRecord *keys=NULL;
    size_t count=0,groups=0;
    bool only=incident_only(d);
    for(size_t i=0;i<c->count;++i) if(!only || c->records[i].call_status==DROPPED) ++count;
    if (!count) return CALL_OK;
    if(count>SIZE_MAX/sizeof *keys) return CALL_ERROR_LIMIT;
    keys=A_REALLOC(NULL,count*sizeof *keys);
    if(!keys) return CALL_ERROR_MEMORY;
    count=0;
    for(size_t i=0;i<c->count;++i)
        if(!only || c->records[i].call_status==DROPPED) keys[count++]=make_key(&c->records[i],d);
    qsort(keys,count,sizeof *keys,compare_key_order);
    for(size_t i=0;i<count;++i) if(!i || compare_key(&keys[i-1],&keys[i])) ++groups;
    if(groups>SIZE_MAX/sizeof *out->items) { A_FREE(keys); return CALL_ERROR_LIMIT; }
    out->items=A_REALLOC(NULL,groups*sizeof *out->items);
    if(!out->items) { A_FREE(keys); return CALL_ERROR_MEMORY; }
    memset(out->items,0,groups*sizeof *out->items);
    out->count=0;
    for(size_t i=0;i<count;++i) {
        GroupStatistics *g;
        if(!i || compare_key(&keys[i-1],&keys[i])) {
            g=&out->items[out->count++]; g->part_count=keys[i].count;
            for(size_t j=0;j<g->part_count;++j)
                memcpy(g->parts[j],keys[i].parts[j],keys[i].lengths[j]);
            strcpy(g->key,g->parts[0]);
        }
        g=&out->items[out->count-1]; accumulate_group(g,keys[i].record);
    }
    A_FREE(keys);
    for(size_t i=0;i<out->count;++i) {
        GroupStatistics *g=&out->items[i];
        g->average_duration=g->duration.mean; g->average_signal_strength=g->signal.mean;
        g->incident_share=percent(g->dropped_calls,all_drops,true);
        g->success_rate=percent(g->successful_calls,g->total_calls,eligible(c)&&!only);
        g->drop_rate=percent(g->dropped_calls,g->total_calls,eligible(c)&&!only);
        g->failure_rate=percent(g->failed_calls,g->total_calls,eligible(c)&&!only);
    }
    qsort(out->items,out->count,sizeof *out->items,compare_rank);
    return CALL_OK;
}
void free_statistics_table(StatisticsTable *table)
{
    if(table) { A_FREE(table->items); *table=(StatisticsTable){0}; }
}
static void tables(AnalyticsSummary *s, StatisticsTable *out[11])
{
    out[0]=&s->operators; out[1]=&s->cities; out[2]=&s->towers;
    out[3]=&s->networks; out[4]=&s->drop_reasons; out[5]=&s->hours;
    out[6]=&s->dates; out[7]=&s->operator_cities; out[8]=&s->operator_networks;
    out[9]=&s->tower_networks; out[10]=&s->reason_networks;
}
void free_analytics_summary(AnalyticsSummary *s)
{
    StatisticsTable *list[11];
    if(!s) return;
    tables(s,list); for(size_t i=0;i<11;++i) free_statistics_table(list[i]);
    *s=(AnalyticsSummary){0};
}
CallError analyse_calls_by(const CallCollection *c, GroupDimension d, StatisticsTable *out)
{
    CallError error;
    if(!out || out->items || out->count || d<GROUP_OPERATOR || d>GROUP_REASON_NETWORK)
        return CALL_ERROR_ARGUMENT;
    error=check_collection(c); if(error!=CALL_OK) return error;
    error=group(c,d,totals(c).dropped,out);
    if(error!=CALL_OK) free_statistics_table(out);
    return error;
}
CallError generate_analytics_summary(const CallCollection *c, AnalyticsSummary *out)
{
    AnalyticsSummary s={0};
    StatisticsTable *list[11],*existing[11];
    Totals t;
    CallError error;
    if(!out) return CALL_ERROR_ARGUMENT;
    tables(out,existing);
    for(size_t i=0;i<11;++i) if(existing[i]->items || existing[i]->count) return CALL_ERROR_ARGUMENT;
    *out=(AnalyticsSummary){0};
    error=check_collection(c); if(error!=CALL_OK) return error;
    t=totals(c);
    s.dataset_type=c->dataset_type; s.parsing=c->parsing;
    s.attempts_complete=c->attempts_complete; s.rates_eligible=eligible(c);
    s.total_calls=c->count; s.successful_calls=t.success; s.dropped_calls=t.dropped; s.failed_calls=t.failed;
    s.duration=t.duration; s.dropped_duration=t.by_status[DROPPED];
    s.successful_duration=t.by_status[SUCCESS]; s.failed_duration=t.by_status[FAILED]; s.signal=t.signal;
    s.average_duration=t.duration.mean; s.average_duration_before_drop=s.dropped_duration.mean;
    s.average_signal_strength=t.signal.mean;
    s.success_rate=percent(t.success,c->count,s.rates_eligible);
    s.drop_rate=percent(t.dropped,c->count,s.rates_eligible);
    s.failure_rate=percent(t.failed,c->count,s.rates_eligible);
    for(size_t i=0;i<c->count;++i) {
        const char *ts=c->records[i].timestamp;
        if(!i || strcmp(ts,s.earliest_timestamp)<0) strcpy(s.earliest_timestamp,ts);
        if(!i || strcmp(ts,s.latest_timestamp)>0) strcpy(s.latest_timestamp,ts);
    }
    s.has_timestamps=c->count>0;
    tables(&s,list);
    for(size_t i=0;i<11;++i) {
        error=group(c,(GroupDimension)i,t.dropped,list[i]);
        if(error!=CALL_OK) { free_analytics_summary(&s); return error; }
    }
    if(s.hours.count) {
        s.has_incident_peak=true;
        memcpy(s.peak_incident_hour,s.hours.items[0].key,2);
        memcpy(s.peak_incident_date,s.dates.items[0].key,10);
    }
    *out=s; return CALL_OK;
}
