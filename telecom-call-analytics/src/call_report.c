#include "call_report.h"
#include <locale.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef CALL_REPORT_TESTING
extern size_t report_test_write(const void *, size_t, size_t, FILE *);
#define R_WRITE report_test_write
#else
#define R_WRITE fwrite
#endif

typedef struct { FILE *file; CallError error; bool csv_first; size_t used; char buffer[16384]; } Writer;
static const char *const names[] = {"overall_summary","operator_analytics","city_analytics",
    "tower_analytics","network_analytics","drop_reason_analytics","hourly_analytics",
    "daily_analytics","operator_city_analytics","operator_network_analytics",
    "tower_network_analytics","reason_network_analytics"};
static const char *const dimension_names[] = {"operator","city","tower","network","reason",
    "hour","date","operator_city","operator_network","tower_network","reason_network"};
static const char *const limitations[] = {
    "source_is_synthetic_not_verified_production_telemetry",
    "recorded_reasons_are_dataset_labels_not_confirmed_root_causes",
    "incident_counts_do_not_establish_comparative_network_reliability",
    "network_counters_traffic_exposure_and_infrastructure_logs_not_included",
    "timestamp_timezone_unspecified_and_missing_periods_have_unknown_coverage",
    "incident_shares_are_not_attempt_based_rates"
};
static void drain(Writer *w)
{
    if(w->error==CALL_OK && w->used && R_WRITE(w->buffer,1,w->used,w->file)!=w->used)
        w->error=CALL_ERROR_IO;
    w->used=0;
}
static void raw(Writer *w,const char *s,size_t n)
{
    while(n && w->error==CALL_OK){
        size_t available=sizeof w->buffer-w->used;
        size_t chunk=n<available?n:available;
        memcpy(w->buffer+w->used,s,chunk);w->used+=chunk;s+=chunk;n-=chunk;
        if(w->used==sizeof w->buffer)drain(w);
    }
}
static void text(Writer *w,const char *s){raw(w,s,strlen(s));}
static void integer(Writer *w,size_t n)
{
    char s[3*sizeof(size_t)+2];int len=snprintf(s,sizeof s,"%zu",n);
    if(len<0 || (size_t)len>=sizeof s){w->error=CALL_ERROR_LIMIT;return;}
    raw(w,s,(size_t)len);
}
static void real(Writer *w,double v)
{
    char s[128];int len=snprintf(s,sizeof s,"%.17g",v);
    const char *decimal=localeconv()->decimal_point,*at;
    if(!isfinite(v)){w->error=CALL_ERROR_DATA;return;}
    if(len<0 || (size_t)len>=sizeof s){w->error=CALL_ERROR_LIMIT;return;}
    at=decimal[0]?strstr(s,decimal):NULL;
    if(at && strcmp(decimal,".")){
        raw(w,s,(size_t)(at-s));text(w,".");text(w,at+strlen(decimal));
    }else text(w,s);
}
/* Strict UTF-8: no overlong encodings, surrogate codepoints or >U+10FFFF. */
static bool utf8(const char *s)
{
    const unsigned char *p=(const unsigned char *)s;
    while(*p){
        unsigned char first=*p++;size_t n;uint32_t cp,minimum;
        if(first<0x80)continue;
        if(first>=0xc2 && first<=0xdf){n=1;cp=first&31;minimum=0x80;}
        else if(first>=0xe0 && first<=0xef){n=2;cp=first&15;minimum=0x800;}
        else if(first>=0xf0 && first<=0xf4){n=3;cp=first&7;minimum=0x10000;}
        else return false;
        for(size_t i=0;i<n;++i){if(!*p || (*p&0xc0)!=0x80)return false;cp=(cp<<6)|(*p++&63);}
        if(cp<minimum || cp>0x10ffff || (cp>=0xd800 && cp<=0xdfff))return false;
    }
    return true;
}
static bool bounded(const char *s,size_t capacity)
{return memchr(s,0,capacity)!=NULL && utf8(s);}
static const char *basename_only(const char *s)
{
    const char *base=s;
    for(;*s;++s)if(*s=='/' || *s=='\\')base=s+1;
    return base;
}
static void quoted(Writer *w,const char *s)
{
    static const char hex[]="0123456789abcdef";
    text(w,"\"");
    for(const unsigned char *p=(const unsigned char *)s;*p;++p){
        if(*p=='"')text(w,"\\\"");else if(*p=='\\')text(w,"\\\\");
        else if(*p<32 || *p==127){char escaped[]={ '\\','u','0','0',hex[*p>>4],hex[*p&15] };raw(w,escaped,6);}
        else raw(w,(const char *)p,1);
    }
    text(w,"\"");
}
static void terminal_text(Writer *w,const char *s)
{
    /* Render terminal control bytes as printable JSON escapes, preventing ANSI
     * injection and keeping one logical report line per source label. */
    quoted(w,s);
}
static void csv_separator(Writer *w)
{if(!w->csv_first)text(w,",");w->csv_first=false;}
static void csv_text(Writer *w,const char *s)
{
    const unsigned char *p=(const unsigned char *)s;bool protect=false;
    /* Quote all text; prefix apostrophe if leading whitespace/control exists or
     * first non-whitespace byte is a spreadsheet formula trigger. */
    if(*p && (*p<=32 || *p==127 || *p>=128))protect=true;
    while(*p && (*p<=32 || *p==127))++p;
    if(*p=='=' || *p=='+' || *p=='-' || *p=='@')protect=true;
    csv_separator(w);text(w,"\"");if(protect)text(w,"'");
    for(;*s;++s){if(*s=='"')text(w,"\"");raw(w,s,1);}
    text(w,"\"");
}
static void csv_integer(Writer *w,size_t n){csv_separator(w);integer(w,n);}
static void csv_bool(Writer *w,bool b){csv_separator(w);text(w,b?"true":"false");}
static void csv_metric(Writer *w,CallMetric m)
{csv_separator(w);if(m.available)real(w,m.value);csv_bool(w,m.available);}
static void csv_end(Writer *w){text(w,"\n");w->csv_first=true;}
static void json_metric(Writer *w,CallMetric m,const char *unit,const char *reason)
{
    text(w,"{\"value\":");if(m.available)real(w,m.value);else text(w,"null");
    text(w,",\"available\":");text(w,m.available?"true":"false");
    text(w,",\"unit\":");quoted(w,unit);
    if(!m.available){text(w,",\"reason\":");quoted(w,reason);}
    text(w,"}");
}
static void json_measurement(Writer *w,MeasurementStatistics m,const char *unit)
{
    text(w,"{\"observations\":");integer(w,m.observations);
    text(w,",\"minimum\":");json_metric(w,m.minimum,unit,"no_observations");
    text(w,",\"maximum\":");json_metric(w,m.maximum,unit,"no_observations");
    text(w,",\"mean\":");json_metric(w,m.mean,unit,"no_observations");text(w,"}");
}
static void get_tables(const AnalyticsSummary *s,const StatisticsTable *t[11])
{
    t[0]=&s->operators;t[1]=&s->cities;t[2]=&s->towers;t[3]=&s->networks;t[4]=&s->drop_reasons;
    t[5]=&s->hours;t[6]=&s->dates;t[7]=&s->operator_cities;t[8]=&s->operator_networks;
    t[9]=&s->tower_networks;t[10]=&s->reason_networks;
}
static bool valid_metric(CallMetric m)
{return isfinite(m.value) && (m.available || m.value==0);}
static bool valid_measurement(MeasurementStatistics m,size_t n)
{
    return m.observations==n && valid_metric(m.minimum) && valid_metric(m.maximum) && valid_metric(m.mean) &&
        m.minimum.available==(n>0) && m.maximum.available==(n>0) && m.mean.available==(n>0) &&
        (!n || (m.minimum.value<=m.maximum.value &&
        m.mean.value>=m.minimum.value-fabs(m.minimum.value)*1e-12 &&
        m.mean.value<=m.maximum.value+fabs(m.maximum.value)*1e-12));
}
static bool counts(size_t total,size_t a,size_t b,size_t c)
{return a<=total && b<=total-a && c==total-a-b;}
static bool rate(CallMetric m,bool available)
{return valid_metric(m) && m.available==available && (!available || (m.value>=0 && m.value<=100));}
static bool same_metric(CallMetric a,CallMetric b)
{return a.available==b.available && a.value==b.value;}
static bool valid_summary(const AnalyticsSummary *s)
{
    const StatisticsTable *tables[11];
    static const size_t parts[]={1,1,3,1,1,1,1,2,2,4,2};
    if(s->dataset_type!=DATASET_DROPPED_ONLY && s->dataset_type!=DATASET_SYNTHETIC_ATTEMPTS)return false;
    if(!counts(s->total_calls,s->successful_calls,s->dropped_calls,s->failed_calls))return false;
    if(s->dataset_type==DATASET_DROPPED_ONLY && (s->attempts_complete || s->rates_eligible || s->total_calls!=s->dropped_calls))return false;
    if(s->rates_eligible && (!s->attempts_complete || !s->total_calls || s->parsing.invalid_records ||
       s->parsing.file_io_errors || s->parsing.malformed_records || s->parsing.duplicate_ids ||
       s->parsing.missing_required_fields))return false;
    if(!rate(s->success_rate,s->rates_eligible)||!rate(s->drop_rate,s->rates_eligible)||!rate(s->failure_rate,s->rates_eligible))return false;
    if(!valid_measurement(s->duration,s->total_calls)||!valid_measurement(s->dropped_duration,s->dropped_calls)||
       !valid_measurement(s->successful_duration,s->successful_calls)||!valid_measurement(s->failed_duration,s->failed_calls)||
       !valid_measurement(s->signal,s->total_calls))return false;
    if(!valid_metric(s->average_duration)||!valid_metric(s->average_duration_before_drop)||!valid_metric(s->average_signal_strength)||
       !same_metric(s->average_duration,s->duration.mean)||!same_metric(s->average_duration_before_drop,s->dropped_duration.mean)||
       !same_metric(s->average_signal_strength,s->signal.mean))return false;
    if(!bounded(s->earliest_timestamp,sizeof s->earliest_timestamp)||!bounded(s->latest_timestamp,sizeof s->latest_timestamp)||
       !bounded(s->peak_incident_hour,sizeof s->peak_incident_hour)||!bounded(s->peak_incident_date,sizeof s->peak_incident_date))return false;
    if(s->has_timestamps!=(s->total_calls>0) || s->has_incident_peak!=(s->dropped_calls>0))return false;
    if(s->has_timestamps && (strlen(s->earliest_timestamp)!=19 || strlen(s->latest_timestamp)!=19 ||
       strcmp(s->earliest_timestamp,s->latest_timestamp)>0))return false;
    if(s->has_incident_peak && (strlen(s->peak_incident_hour)!=2 || strlen(s->peak_incident_date)!=10))return false;
    get_tables(s,tables);
    for(size_t d=0;d<11;++d){
        const StatisticsTable *t=tables[d];size_t total=0,drops=0;bool only=d==4 || d==5 || d==6 || d==10;
        size_t expected=only?s->dropped_calls:s->total_calls;
        if((t->count && !t->items) || t->count>expected || t->count>SIZE_MAX/sizeof *t->items)return false;
        for(size_t i=0;i<t->count;++i){
            const GroupStatistics *g=&t->items[i];
            if(!g->total_calls || !counts(g->total_calls,g->successful_calls,g->dropped_calls,g->failed_calls)||
               g->part_count!=parts[d] || !bounded(g->key,sizeof g->key))return false;
            for(size_t j=0;j<4;++j)if(!bounded(g->parts[j],sizeof g->parts[j]) ||
                (j<g->part_count && !g->parts[j][0]))return false;
            if(strcmp(g->key,g->parts[0]) || total>expected || g->total_calls>expected-total ||
               drops>s->dropped_calls || g->dropped_calls>s->dropped_calls-drops)return false;
            total+=g->total_calls;drops+=g->dropped_calls;
            if(!valid_measurement(g->duration,g->total_calls)||!valid_measurement(g->duration_before_drop,g->dropped_calls)||
               !valid_measurement(g->signal,g->total_calls)||!valid_metric(g->average_duration)||!valid_metric(g->average_signal_strength)||
               !same_metric(g->average_duration,g->duration.mean)||!same_metric(g->average_signal_strength,g->signal.mean)||
               !rate(g->incident_share,s->dropped_calls>0)||!rate(g->success_rate,s->rates_eligible&&!only)||
               !rate(g->drop_rate,s->rates_eligible&&!only)||!rate(g->failure_rate,s->rates_eligible&&!only))return false;
        }
        if(total!=expected || drops!=s->dropped_calls)return false;
    }
    return true;
}
static void json_counts(Writer *w,size_t total,size_t success,size_t dropped,size_t failed)
{
    text(w,"{\"total_records\":");integer(w,total);text(w,",\"observed_success\":");integer(w,success);
    text(w,",\"observed_dropped\":");integer(w,dropped);text(w,",\"observed_failed\":");integer(w,failed);text(w,"}");
}
static void json_rates(Writer *w,CallMetric success,CallMetric dropped,CallMetric failed)
{
    text(w,"{\"success\":");json_metric(w,success,"percent","complete_attempted_call_denominator_unavailable_or_incident_only_view");
    text(w,",\"drop\":");json_metric(w,dropped,"percent","complete_attempted_call_denominator_unavailable_or_incident_only_view");
    text(w,",\"failure\":");json_metric(w,failed,"percent","complete_attempted_call_denominator_unavailable_or_incident_only_view");text(w,"}");
}
static void json_group(Writer *w,const GroupStatistics *g,const AnalyticsSummary *s)
{
    text(w,"{\"identity\":[");for(size_t j=0;j<g->part_count;++j){if(j)text(w,",");quoted(w,g->parts[j]);}
    text(w,"],\"counts\":");json_counts(w,g->total_calls,g->successful_calls,g->dropped_calls,g->failed_calls);
    text(w,",\"incident_share\":");json_metric(w,g->incident_share,"percent","no_recorded_dropped_incidents");
    text(w,",\"incident_share_denominator\":");integer(w,s->dropped_calls);
    text(w,",\"duration_all_status_recorded\":");json_measurement(w,g->duration,"seconds");
    text(w,",\"duration_before_drop\":");json_measurement(w,g->duration_before_drop,"seconds");
    text(w,",\"signal_reported_dbm\":");json_measurement(w,g->signal,"dBm");
    text(w,",\"attempt_rates\":");json_rates(w,g->success_rate,g->drop_rate,g->failure_rate);
    text(w,",\"rate_denominator_attempts\":");if(g->drop_rate.available)integer(w,g->total_calls);else text(w,"null");text(w,"}");
}
static void json_table(Writer *w,const StatisticsTable *t,const AnalyticsSummary *s)
{
    text(w,"{\"total_groups\":");integer(w,t->count);text(w,",\"included_groups\":");integer(w,t->count);
    text(w,",\"truncated\":false,\"groups\":[");
    for(size_t i=0;i<t->count && w->error==CALL_OK;++i){if(i)text(w,",");json_group(w,&t->items[i],s);}
    text(w,"]}");
}
static void json_report(Writer *w,const char *filename,const AnalyticsSummary *s)
{
    const StatisticsTable *tables[11];get_tables(s,tables);
    text(w,"{\"schema_version\":\"1.0.0\",\"dataset\":{\"type\":");
    quoted(w,s->dataset_type==DATASET_DROPPED_ONLY?"dropped_only":"synthetic_attempts");
    text(w,",\"source_name\":");quoted(w,filename);
    text(w,",\"data_origin\":");quoted(w,s->dataset_type==DATASET_DROPPED_ONLY?"synthetic_telecom_incident_dataset":"simulated_attempted_calls");
    text(w,",\"attempts_complete\":");text(w,s->attempts_complete?"true":"false");
    text(w,",\"rates_eligible\":");text(w,s->rates_eligible?"true":"false");
    text(w,",\"accepted_records\":");integer(w,s->total_calls);text(w,"},\"import_statistics\":{");
    {
        const size_t v[]={s->parsing.total_rows,s->parsing.valid_records,s->parsing.invalid_records,s->parsing.malformed_records,
            s->parsing.duplicate_ids,s->parsing.missing_required_fields,s->parsing.warning_records,s->parsing.file_io_errors};
        const char *const k[]={"total_rows","valid_records","invalid_records","malformed_records","duplicate_ids","missing_required_fields","warning_records","file_io_errors"};
        for(size_t i=0;i<8;++i){if(i)text(w,",");quoted(w,k[i]);text(w,":");integer(w,v[i]);}
    }
    text(w,"},\"overall_analytics\":{\"counts\":");json_counts(w,s->total_calls,s->successful_calls,s->dropped_calls,s->failed_calls);
    text(w,",\"attempt_rates\":");json_rates(w,s->success_rate,s->drop_rate,s->failure_rate);
    text(w,",\"rate_denominator_attempts\":");if(s->rates_eligible)integer(w,s->total_calls);else text(w,"null");
    text(w,"},\"duration_analytics\":{\"all_status_recorded\":");json_measurement(w,s->duration,"seconds");
    text(w,",\"before_drop\":");json_measurement(w,s->dropped_duration,"seconds");
    text(w,",\"successful_call\":");json_measurement(w,s->successful_duration,"seconds");
    text(w,",\"failed_attempt_recorded\":");json_measurement(w,s->failed_duration,"seconds");
    text(w,"},\"signal_analytics\":");json_measurement(w,s->signal,"dBm");
    text(w,",\"grouped_analytics\":{");
    for(size_t i=0;i<5;++i){if(i)text(w,",");quoted(w,dimension_names[i]);text(w,":");json_table(w,tables[i],s);}
    text(w,"},\"temporal_analytics\":{\"earliest_timestamp\":");if(s->has_timestamps)quoted(w,s->earliest_timestamp);else text(w,"null");
    text(w,",\"latest_timestamp\":");if(s->has_timestamps)quoted(w,s->latest_timestamp);else text(w,"null");
    text(w,",\"peak_incident_hour\":");if(s->has_incident_peak)quoted(w,s->peak_incident_hour);else text(w,"null");
    text(w,",\"peak_incident_date\":");if(s->has_incident_peak)quoted(w,s->peak_incident_date);else text(w,"null");
    for(size_t i=5;i<7;++i){text(w,",");quoted(w,dimension_names[i]);text(w,":");json_table(w,tables[i],s);}
    text(w,"},\"composite_analytics\":{");
    for(size_t i=7;i<11;++i){if(i!=7)text(w,",");quoted(w,dimension_names[i]);text(w,":");json_table(w,tables[i],s);}
    text(w,"},\"metric_definitions\":{");
    text(w,"\"recorded_incident_count\":\"accepted DROPPED records, not all network incidents\","
      "\"observed_status_count\":\"accepted records carrying the status; zero is not population absence\","
      "\"incident_share\":\"group drops / all accepted drops * 100\","
      "\"attempt_rates\":\"status count / eligible all-status attempts * 100; group denominator is group attempts\","
      "\"duration_before_drop\":\"DROPPED seconds only; mean over contributing observations\","
      "\"mean_signal\":\"arithmetic mean reported dBm, not average linear power\","
      "\"identity\":\"ordered tuple; tower=(tower_id,operator,city), tower_network appends network\","
      "\"time_buckets\":\"observed dropped-event wall-time HH or YYYY-MM-DD; no coverage inferred\","
      "\"ranking\":\"dropped count descending then identity tuple bytewise ascending\"},"
      "\"data_quality\":{\"rejected_rows_are_not_silent\":true,\"diagnostic_values_excluded\":true,"
      "\"counter_subsets_may_overlap\":true},\"limitations\":[");
    for(size_t i=0;i<sizeof limitations/sizeof limitations[0];++i){if(i)text(w,",");quoted(w,limitations[i]);}
    if(!s->rates_eligible)text(w,",\"complete_attempted_call_denominator_unavailable\"");
    if(s->dataset_type==DATASET_DROPPED_ONLY)text(w,",\"dropped_incidents_only_success_failure_and_drop_rates_unavailable\"");
    text(w,"],\"report_metadata\":{\"canonical_full_report\":true,\"phone_fields_excluded\":true,"
        "\"source_paths_excluded\":true,\"utf8_policy\":\"reject_invalid_before_output\",\"generation_timestamp_included\":false}}\n");
}
static void csv_measurement(Writer *w,MeasurementStatistics m)
{csv_integer(w,m.observations);csv_metric(w,m.minimum);csv_metric(w,m.maximum);csv_metric(w,m.mean);}
static void csv_measure_headers(Writer *w,const char *prefix)
{
    const char *suffix[]={"_observations","_minimum","_minimum_available","_maximum","_maximum_available","_mean","_mean_available"};
    for(size_t i=0;i<7;++i){char name[96];int n=snprintf(name,sizeof name,"%s%s",prefix,suffix[i]);
        if(n<0 || (size_t)n>=sizeof name){w->error=CALL_ERROR_LIMIT;return;}csv_text(w,name);}
}
static void csv_rates(Writer *w,CallMetric a,CallMetric b,CallMetric c)
{csv_metric(w,a);csv_metric(w,b);csv_metric(w,c);}
static void csv_common_headers(Writer *w)
{
    const char *head[]={"total_records","observed_success","observed_dropped","observed_failed","incident_share_percent","incident_share_available"};
    for(size_t i=0;i<6;++i)csv_text(w,head[i]);
    csv_measure_headers(w,"duration_all_status_seconds");csv_measure_headers(w,"duration_before_drop_seconds");csv_measure_headers(w,"signal_reported_dbm");
    const char *tail[]={"success_rate_percent","success_rate_available","drop_rate_percent","drop_rate_available","failure_rate_percent","failure_rate_available"};
    for(size_t i=0;i<6;++i)csv_text(w,tail[i]);
}
static void csv_report(Writer *w,const char *filename,const AnalyticsSummary *s,size_t table)
{
    const StatisticsTable *tables[11];get_tables(s,tables);
    if(table){
        for(size_t i=0;i<4;++i){char name[24];(void)snprintf(name,sizeof name,"identity_%zu",i+1);csv_text(w,name);}
        csv_text(w,"identity_part_count");csv_common_headers(w);csv_end(w);
        const StatisticsTable *t=tables[table-1];
        for(size_t i=0;i<t->count && w->error==CALL_OK;++i){const GroupStatistics *g=&t->items[i];
            for(size_t j=0;j<4;++j)csv_text(w,g->parts[j]);csv_integer(w,g->part_count);
            csv_integer(w,g->total_calls);csv_integer(w,g->successful_calls);csv_integer(w,g->dropped_calls);csv_integer(w,g->failed_calls);
            csv_metric(w,g->incident_share);csv_measurement(w,g->duration);csv_measurement(w,g->duration_before_drop);csv_measurement(w,g->signal);
            csv_rates(w,g->success_rate,g->drop_rate,g->failure_rate);csv_end(w);
        }
    }else{
        const char *head[]={"schema_version","source_name","dataset_type","data_origin","attempts_complete","rates_eligible",
            "total_rows","valid_records","invalid_records","malformed_records","duplicate_ids","missing_required_fields","warning_records","file_io_errors",
            "total_records","observed_success","observed_dropped","observed_failed"};
        for(size_t i=0;i<18;++i)csv_text(w,head[i]);
        csv_measure_headers(w,"duration_all_status_seconds");csv_measure_headers(w,"duration_before_drop_seconds");
        csv_measure_headers(w,"successful_call_seconds");csv_measure_headers(w,"failed_attempt_seconds");csv_measure_headers(w,"signal_reported_dbm");
        const char *tail[]={"success_rate_percent","success_rate_available","drop_rate_percent","drop_rate_available","failure_rate_percent","failure_rate_available",
            "earliest_timestamp","latest_timestamp","peak_incident_hour","peak_incident_date","limitations"};
        for(size_t i=0;i<11;++i)csv_text(w,tail[i]);csv_end(w);
        csv_text(w,"1.0.0");csv_text(w,filename);csv_text(w,s->dataset_type==DATASET_DROPPED_ONLY?"dropped_only":"synthetic_attempts");
        csv_text(w,s->dataset_type==DATASET_DROPPED_ONLY?"synthetic_telecom_incident_dataset":"simulated_attempted_calls");
        csv_bool(w,s->attempts_complete);csv_bool(w,s->rates_eligible);
        const size_t v[]={s->parsing.total_rows,s->parsing.valid_records,s->parsing.invalid_records,s->parsing.malformed_records,s->parsing.duplicate_ids,
            s->parsing.missing_required_fields,s->parsing.warning_records,s->parsing.file_io_errors,s->total_calls,s->successful_calls,s->dropped_calls,s->failed_calls};
        for(size_t i=0;i<12;++i)csv_integer(w,v[i]);
        csv_measurement(w,s->duration);csv_measurement(w,s->dropped_duration);csv_measurement(w,s->successful_duration);csv_measurement(w,s->failed_duration);csv_measurement(w,s->signal);
        csv_rates(w,s->success_rate,s->drop_rate,s->failure_rate);
        csv_text(w,s->earliest_timestamp);csv_text(w,s->latest_timestamp);csv_text(w,s->peak_incident_hour);csv_text(w,s->peak_incident_date);
        csv_text(w,"Synthetic source; incident shares are not attempt rates; recorded reasons are not confirmed root causes; no reliability inference; no network counters, traffic exposure or infrastructure logs; timezone unspecified; unavailable rates require a complete attempted denominator.");csv_end(w);
    }
}
static void terminal_number(Writer *w,CallMetric m){if(m.available)real(w,m.value);else text(w,"unavailable");}
static void terminal_measure(Writer *w,const char *name,MeasurementStatistics m)
{
    text(w,name);text(w,": observations=");integer(w,m.observations);text(w," min=");terminal_number(w,m.minimum);
    text(w," max=");terminal_number(w,m.maximum);text(w," mean=");terminal_number(w,m.mean);text(w,"\n");
}
static void terminal_report(Writer *w,const char *filename,const AnalyticsSummary *s,size_t top)
{
    const StatisticsTable *tables[11];get_tables(s,tables);
    text(w,"Telecom Call Analytics — factual report\nSource: ");terminal_text(w,filename);
    text(w,"\nDataset: ");text(w,s->dataset_type==DATASET_DROPPED_ONLY?"synthetic dropped-only incidents":"simulated attempted calls");
    text(w,"\nAttempts complete: ");text(w,s->attempts_complete?"true":"false");text(w,"; rates eligible: ");text(w,s->rates_eligible?"true":"false");
    const char *label[]={"Source rows","Accepted","Rejected","Malformed","Duplicates","Missing required","Warnings","I/O errors","Analysed","Observed SUCCESS","Observed DROPPED","Observed FAILED"};
    const size_t v[]={s->parsing.total_rows,s->parsing.valid_records,s->parsing.invalid_records,s->parsing.malformed_records,s->parsing.duplicate_ids,
        s->parsing.missing_required_fields,s->parsing.warning_records,s->parsing.file_io_errors,s->total_calls,s->successful_calls,s->dropped_calls,s->failed_calls};
    for(size_t i=0;i<12;++i){text(w,"\n");text(w,label[i]);text(w,": ");integer(w,v[i]);}
    text(w,"\nSuccess rate (%): ");terminal_number(w,s->success_rate);text(w,"\nDrop rate (%): ");terminal_number(w,s->drop_rate);
    text(w,"\nFailure rate (%): ");terminal_number(w,s->failure_rate);text(w,"\n");
    terminal_measure(w,"Duration before drop (seconds)",s->dropped_duration);
    terminal_measure(w,"Successful-call duration (seconds)",s->successful_duration);
    terminal_measure(w,"Failed-attempt recorded duration (seconds)",s->failed_duration);
    terminal_measure(w,"All-status recorded duration (seconds; mixed semantics)",s->duration);
    terminal_measure(w,"Mean reported signal dBm (not linear power)",s->signal);
    text(w,"Time bounds: ");if(s->has_timestamps){terminal_text(w,s->earliest_timestamp);text(w," to ");terminal_text(w,s->latest_timestamp);}else text(w,"unavailable");
    text(w,"\nPeak recorded hour/date: ");if(s->has_incident_peak){terminal_text(w,s->peak_incident_hour);text(w," / ");terminal_text(w,s->peak_incident_date);}else text(w,"unavailable");text(w,"\n");
    for(size_t d=0;d<11 && w->error==CALL_OK;++d){
        const StatisticsTable *t=tables[d];size_t n=t->count<top?t->count:top;
        text(w,"\n");text(w,dimension_names[d]);text(w,": displayed=");integer(w,n);text(w," total_groups=");integer(w,t->count);
        text(w," selection=highest recorded drops, identity tuple tie-break; truncated=");text(w,n<t->count?"true\n":"false\n");
        for(size_t i=0;i<n;++i){const GroupStatistics *g=&t->items[i];
            for(size_t j=0;j<g->part_count;++j){if(j)text(w," / ");terminal_text(w,g->parts[j]);}
            text(w," records=");integer(w,g->total_calls);text(w," success=");integer(w,g->successful_calls);text(w," drops=");integer(w,g->dropped_calls);text(w," failed=");integer(w,g->failed_calls);
            text(w," incident_share_percent=");terminal_number(w,g->incident_share);
            text(w," duration_before_drop_mean_seconds=");terminal_number(w,g->duration_before_drop.mean);
            text(w," mean_reported_dbm=");terminal_number(w,g->signal.mean);
            text(w," success/drop/failure_rate_percent=");terminal_number(w,g->success_rate);text(w,"/");terminal_number(w,g->drop_rate);text(w,"/");terminal_number(w,g->failure_rate);text(w,"\n");
        }
    }
    text(w,"\nLimitations:\n");for(size_t i=0;i<sizeof limitations/sizeof limitations[0];++i){text(w,"- ");text(w,limitations[i]);text(w,"\n");}
    if(!s->rates_eligible)text(w,"- Complete attempted-call denominator unavailable; success, failure and drop rates unavailable.\n");
    if(s->dataset_type==DATASET_DROPPED_ONLY)text(w,"- Original source contains only dropped-call incidents.\n");
}
CallReportOptions call_report_defaults(void){return (CallReportOptions){10,0};}
const char *call_report_table_name(size_t table){return table<CALL_REPORT_CSV_TABLES?names[table]:NULL;}
CallError write_call_report_with_options(FILE *destination,ReportFormat format,const char *filename,
                                        const AnalyticsSummary *s,const CallReportOptions *options)
{
    Writer w={.file=destination,.error=CALL_OK,.csv_first=true};
    if(!destination || !filename || !s || !options || format<REPORT_TERMINAL || format>REPORT_JSON ||
       options->csv_table>=CALL_REPORT_CSV_TABLES)return CALL_ERROR_ARGUMENT;
    if(!utf8(filename) || !valid_summary(s))return CALL_ERROR_DATA;
    filename=basename_only(filename);
    if(format==REPORT_JSON)json_report(&w,filename,s);
    else if(format==REPORT_CSV)csv_report(&w,filename,s,options->csv_table);
    else terminal_report(&w,filename,s,options->top_k);
    drain(&w);
    if(ferror(destination))return CALL_ERROR_IO;
    return w.error;
}
CallError write_call_report(FILE *destination,ReportFormat format,const char *filename,const AnalyticsSummary *s)
{CallReportOptions o=call_report_defaults();return write_call_report_with_options(destination,format,filename,s,&o);}
