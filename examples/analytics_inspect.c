#define _POSIX_C_SOURCE 200809L
#include "call_analytics.h"
#include "csv_parser.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double seconds(void)
{
    struct timespec t;
#ifdef CLOCK_MONOTONIC
    if(clock_gettime(CLOCK_MONOTONIC,&t)!=0) return -1;
#else
    if(timespec_get(&t,TIME_UTC)!=TIME_UTC)return -1;
#endif
    return (double)t.tv_sec+(double)t.tv_nsec/1e9;
}
static void diagnostic(size_t row,const ValidationResult *r,void *context)
{
    size_t *count=context;
    if((*count)++<10)fprintf(stderr,"row=%zu severity=%d field=%s reason=%s\n",row,(int)r->severity,r->field,r->message);
}
static void value(CallMetric m){if(m.available)printf("%.17g",m.value);else printf("-");}
static void measurement(const char *name,MeasurementStatistics m)
{
    printf("M\t%s\t%zu\t",name,m.observations);value(m.minimum);putchar('\t');value(m.maximum);putchar('\t');value(m.mean);putchar('\n');
}
static int table(const char *name,const StatisticsTable *t,bool all,size_t expected,size_t drops)
{
    size_t sum=0,drop_sum=0;
    for(size_t i=0;i<t->count;++i){sum+=t->items[i].total_calls;drop_sum+=t->items[i].dropped_calls;}
    if(sum!=expected || drop_sum!=drops){fprintf(stderr,"Group reconciliation failed\n");return 0;}
    printf("D\t%s\t%zu\t%zu\t%zu\n",name,t->count,sum,drop_sum);
    for(size_t i=0;i<t->count && (all || i<10);++i){
        const GroupStatistics *g=&t->items[i];
        printf("G\t%s",name);
        for(size_t j=0;j<4;++j)printf("\t%s",g->parts[j]);
        printf("\t%zu\t%zu\t%zu\t%zu\t",g->total_calls,g->successful_calls,g->dropped_calls,g->failed_calls);
        value(g->incident_share);putchar('\t');value(g->duration_before_drop.mean);putchar('\t');value(g->signal.mean);
        putchar('\t');value(g->drop_rate);
        putchar('\t');value(g->duration_before_drop.minimum);putchar('\t');value(g->duration_before_drop.maximum);
        putchar('\t');value(g->signal.minimum);putchar('\t');value(g->signal.maximum);
        printf("\t%zu\t%zu\t",g->duration_before_drop.observations,g->signal.observations);
        value(g->success_rate);putchar('\t');value(g->failure_rate);putchar('\n');
    }
    return 1;
}
int main(int argc,char **argv)
{
    CallCollection c={0};AnalyticsSummary s={0};ParsingStats p;CsvLoadOptions o=call_csv_defaults();
    char error[256];size_t diagnostics=0;double start,imported,analysed;bool all;
    if(argc<2 || argc>3 || (argc==3 && strcmp(argv[2],"--all"))){fprintf(stderr,"Usage: %s input.csv [--all]\n",argv[0]);return 2;}
    all=argc==3;o.diagnostic=diagnostic;o.diagnostic_context=&diagnostics;
    start=seconds();
    if(load_call_records(argv[1],&o,&c,&p,error,sizeof error)!=CALL_OK){fprintf(stderr,"%s\n",error);return 1;}
    imported=seconds();
    if(generate_analytics_summary(&c,&s)!=CALL_OK){fprintf(stderr,"Analytics failed\n");free_call_records(&c);return 1;}
    analysed=seconds();
    if(start<0 || imported<0 || analysed<0){fprintf(stderr,"Timer failed\n");free_analytics_summary(&s);free_call_records(&c);return 1;}
    printf("NOTE\tSupplied synthetic dropped-incident data; recorded reasons are not confirmed causes.\n");
    printf("P\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\n",p.total_rows,p.valid_records,p.invalid_records,p.malformed_records,p.missing_required_fields,p.duplicate_ids,p.warning_records,p.file_io_errors,diagnostics);
    printf("S\t%zu\t%zu\t%zu\t%zu\t%d\t%d\n",s.total_calls,s.successful_calls,s.dropped_calls,s.failed_calls,(int)s.attempts_complete,(int)s.rates_eligible);
    printf("R\t");value(s.success_rate);putchar('\t');value(s.drop_rate);putchar('\t');value(s.failure_rate);putchar('\n');
    measurement("duration_before_drop",s.dropped_duration);measurement("signal_reported_dbm",s.signal);
    printf("X\t%s\t%s\t%s\t%s\n",s.earliest_timestamp,s.latest_timestamp,s.peak_incident_hour,s.peak_incident_date);
    {
        const char *names[]={"operator","city","tower","network","reason","hour","date","operator_city","operator_network","tower_network","reason_network"};
        const StatisticsTable *tables[]={&s.operators,&s.cities,&s.towers,&s.networks,&s.drop_reasons,&s.hours,&s.dates,&s.operator_cities,&s.operator_networks,&s.tower_networks,&s.reason_networks};
        for(size_t i=0;i<11;++i)if(!table(names[i],tables[i],all,c.count,s.dropped_calls)){free_analytics_summary(&s);free_call_records(&c);return 1;}
    }
    printf("T\t%.9f\t%.9f\t%.9f\n",imported-start,analysed-imported,analysed-start);
    free_analytics_summary(&s);free_call_records(&c);return 0;
}
