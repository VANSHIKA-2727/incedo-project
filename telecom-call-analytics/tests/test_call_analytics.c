#include "call_analytics.h"
#include "csv_parser.h"
#include <errno.h>
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x); exit(1); } } while(0)
static size_t checks;
static void near(double a,double b) { CHECK(fabs(a-b)<=1e-10*fmax(1,fabs(b))); ++checks; }
static CallRecord record(size_t i)
{
    CallRecord r={0};
    (void)snprintf(r.call_id,sizeof r.call_id,"SIM%zu",i);
    strcpy(r.timestamp,"2025-01-01 01:00:00"); strcpy(r.operator_name,"MTN");
    strcpy(r.city,"Lagos"); strcpy(r.tower_id,"T1"); strcpy(r.network_type,"4G");
    strcpy(r.drop_reason,"weak_signal"); strcpy(r.calling_number,"PRIVATE_CALLER");
    strcpy(r.called_number,"PRIVATE_CALLEE"); r.duration_seconds=100;
    r.signal_strength_dbm=-100; r.call_status=DROPPED; return r;
}
static CallCollection collection(CallRecord *r,size_t n, bool simulated)
{
    CallCollection c={0}; c.records=r; c.count=c.capacity=n;
    c.dataset_type=simulated?DATASET_SYNTHETIC_ATTEMPTS:DATASET_DROPPED_ONLY;
    c.attempts_complete=simulated; return c;
}
static void reconcile(StatisticsTable *t,size_t expected,size_t drops)
{
    size_t count=0,dropped=0; double shares=0;
    for(size_t i=0;i<t->count;++i) {
        GroupStatistics *g=&t->items[i];
        CHECK(g->total_calls==g->successful_calls+g->dropped_calls+g->failed_calls);
        CHECK(strstr(g->key,"PRIVATE")==NULL);
        CHECK(g->duration.observations==g->total_calls);
        CHECK(g->duration_before_drop.observations==g->dropped_calls);
        count+=g->total_calls; dropped+=g->dropped_calls;
        if(drops) { CHECK(g->incident_share.available); shares+=g->incident_share.value; }
        else CHECK(!g->incident_share.available);
        if(i) CHECK(t->items[i-1].dropped_calls>=g->dropped_calls);
    }
    CHECK(count==expected && dropped==drops); if(drops) near(shares,100);
    ++checks;
}
static void original_fixture(void)
{
    CallRecord r[5]; CallCollection c; AnalyticsSummary s={0},again={0};
    const double duration[]={120,80,100,200,150},signal[]={-105,-85,-100,-90,-95};
    for(size_t i=0;i<5;++i) { r[i]=record(i);r[i].duration_seconds=duration[i];r[i].signal_strength_dbm=signal[i]; }
    strcpy(r[1].operator_name,"Airtel");strcpy(r[1].city,"Abuja");strcpy(r[1].drop_reason,"network_congestion");
    strcpy(r[3].operator_name,"Glo");strcpy(r[3].city,"Kano");strcpy(r[3].drop_reason,"equipment_failure");
    strcpy(r[4].drop_reason,"tower_overload");
    c=collection(r,5,false);
    CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    CHECK(s.total_calls==5 && s.dropped_calls==5 && !s.successful_calls && !s.failed_calls);
    CHECK(!s.drop_rate.available && !s.success_rate.available && !s.failure_rate.available);
    near(s.dropped_duration.mean.value,130);near(s.dropped_duration.minimum.value,80);near(s.dropped_duration.maximum.value,200);
    near(s.signal.mean.value,-95);near(s.signal.minimum.value,-105);near(s.signal.maximum.value,-85);
    CHECK(s.operators.count==3 && s.towers.count==3); /* reused T1 split by operator/city */
    CHECK(strcmp(s.operators.items[0].key,"MTN")==0 && s.operators.items[0].dropped_calls==3);
    near(s.operators.items[0].incident_share.value,60);
    CHECK(strcmp(s.drop_reasons.items[0].key,"weak_signal")==0);near(s.drop_reasons.items[0].incident_share.value,40);
    CHECK(strcmp(s.operators.items[1].key,"Airtel")==0);near(s.operators.items[1].incident_share.value,20);
    for(int d=GROUP_OPERATOR;d<=GROUP_REASON_NETWORK;++d) {
        StatisticsTable t={0};CHECK(analyse_calls_by(&c,(GroupDimension)d,&t)==CALL_OK);
        reconcile(&t,5,5);free_statistics_table(&t);free_statistics_table(&t);
    }
    CHECK(generate_analytics_summary(&c,&again)==CALL_OK);
    CHECK(s.towers.count==again.towers.count);
    CHECK(memcmp(s.towers.items,again.towers.items,s.towers.count*sizeof *s.towers.items)==0);
    CHECK(strcmp(r[0].operator_name,"MTN")==0);
    free_analytics_summary(&again);free_analytics_summary(&s);free_analytics_summary(&s);
    CHECK(calculate_total_calls(&c)==5 && count_dropped_calls(&c)==5);
    CHECK(count_successful_calls(&c)==0 && count_failed_calls(&c)==0);
    near(calculate_average_call_duration(&c).value,130);near(calculate_average_signal_strength(&c).value,-95);
    CHECK(!calculate_call_drop_rate(&c).available && errno==0);
    ++checks;
}
static void simulated_fixture(void)
{
    CallRecord r[5]; CallCollection c; AnalyticsSummary s={0};
    CallStatus statuses[]={SUCCESS,SUCCESS,DROPPED,DROPPED,FAILED};
    for(size_t i=0;i<5;++i) {r[i]=record(i);r[i].call_status=statuses[i];if(statuses[i]!=DROPPED)r[i].drop_reason[0]='\0';}
    strcpy(r[0].operator_name,"FutureTel");strcpy(r[2].operator_name,"FutureTel");
    strcpy(r[0].network_type,"6G");c=collection(r,5,true);
    CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    CHECK(s.rates_eligible && s.attempts_complete); near(s.success_rate.value,40);near(s.drop_rate.value,40);near(s.failure_rate.value,20);
    CHECK(s.successful_duration.observations==2 && s.dropped_duration.observations==2 && s.failed_duration.observations==1);
    near(s.operators.items[0].drop_rate.value,50); /* FutureTel tie wins name order, denominator 2 */
    CHECK(strcmp(s.operators.items[0].key,"FutureTel")==0);
    CHECK(!s.drop_reasons.items[0].drop_rate.available && !s.hours.items[0].drop_rate.available);
    reconcile(&s.operators,5,2);reconcile(&s.drop_reasons,2,2);
    free_analytics_summary(&s);
    near(calculate_success_rate(&c).value,40);near(calculate_failure_rate(&c).value,20);near(calculate_call_drop_rate(&c).value,40);
    for(size_t i=0;i<7;++i) {
        CallCollection bad=c;
        switch(i) {
        case 0:bad.attempts_complete=false;break;
        case 1:bad.parsing.invalid_records=1;break;
        case 2:bad.parsing.malformed_records=1;break;
        case 3:bad.parsing.file_io_errors=1;break;
        case 4:bad.parsing.total_rows=6;break;
        case 5:bad.parsing.valid_records=4;break;
        default:bad.parsing.missing_required_fields=1;break;
        }
        CHECK(generate_analytics_summary(&bad,&s)==CALL_OK);
        CHECK(s.total_calls==5 && !s.rates_eligible && !s.drop_rate.available);
        CHECK(!s.operators.items[0].drop_rate.available);free_analytics_summary(&s);++checks;
    }
}
static void temporal_and_boundaries(void)
{
    const char *dates[]={"2023-12-31 23:59:59","2024-01-01 00:00:00","2024-02-29 00:01:00","2024-03-01 23:00:00"};
    CallRecord r[4];CallCollection c;AnalyticsSummary s={0};
    for(size_t i=0;i<4;++i) {r[i]=record(i);strcpy(r[i].timestamp,dates[i]);}
    c=collection(r,4,false);CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    CHECK(s.dates.count==4 && s.hours.count==2 && strcmp(s.peak_incident_hour,"00")==0);
    CHECK(strcmp(s.peak_incident_date,"2023-12-31")==0);
    CHECK(strcmp(s.earliest_timestamp,dates[0])==0 && strcmp(s.latest_timestamp,dates[3])==0);
    CHECK(s.operator_cities.count==1 && s.tower_networks.count==1);
    free_analytics_summary(&s);
    r[0].duration_seconds=0;c=collection(r,1,true);
    CHECK(generate_analytics_summary(&c,&s)==CALL_OK);near(s.duration.mean.value,0);near(s.duration.maximum.value,0);
    near(s.drop_rate.value,100);CHECK(s.duration.observations==1);free_analytics_summary(&s);
    r[0].duration_seconds=DBL_MAX;r[1].duration_seconds=DBL_MAX;
    r[0].signal_strength_dbm=DBL_MAX;r[1].signal_strength_dbm=-DBL_MAX;c=collection(r,2,false);
    CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    CHECK(isfinite(s.duration.mean.value));near(s.signal.mean.value,0);free_analytics_summary(&s);
    c=collection(NULL,0,true);CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    CHECK(!s.duration.mean.available && !s.duration.minimum.available && !s.signal.maximum.available);
    CHECK(!s.drop_rate.available && !s.has_timestamps && !s.has_incident_peak && !s.operators.count);
    free_analytics_summary(&s);++checks;
}
static void distinct_and_composites(void)
{
    CallRecord r[32],before[32];CallCollection c;AnalyticsSummary s={0};
    for(size_t i=0;i<32;++i) {
        r[i]=record(i);
        (void)snprintf(r[i].operator_name,sizeof r[i].operator_name,"Op%02zu",i);
        (void)snprintf(r[i].city,sizeof r[i].city,"City%02zu",i);
        (void)snprintf(r[i].tower_id,sizeof r[i].tower_id,"Tower%02zu",i);
        (void)snprintf(r[i].network_type,sizeof r[i].network_type,"Net%02zu",i);
        (void)snprintf(r[i].drop_reason,sizeof r[i].drop_reason,"Reason%02zu",i);
    }
    memcpy(before,r,sizeof r);c=collection(r,32,false);
    CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    CHECK(s.operators.count==32 && s.cities.count==32 && s.networks.count==32 && s.drop_reasons.count==32);
    for(size_t i=1;i<32;++i) CHECK(strcmp(s.operators.items[i-1].key,s.operators.items[i].key)<0);
    CHECK(memcmp(before,r,sizeof r)==0);reconcile(&s.operators,32,32);free_analytics_summary(&s);
    strcpy(r[0].operator_name,"A|B");strcpy(r[0].city,"C");
    strcpy(r[1].operator_name,"A");strcpy(r[1].city,"B|C");
    strcpy(r[0].tower_id,"Same");strcpy(r[1].tower_id,"Same");c=collection(r,2,false);
    CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    CHECK(s.operator_cities.count==2 && s.towers.count==2 && s.tower_networks.count==2);
    CHECK(strcmp(s.operator_cities.items[0].parts[0],"A")==0);
    free_analytics_summary(&s);
    for(size_t i=0;i<2;++i){r[i].call_status=SUCCESS;r[i].drop_reason[0]='\0';}
    c=collection(r,2,true);CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    CHECK(s.has_timestamps && !s.has_incident_peak && !s.hours.count && !s.dates.count);
    CHECK(!s.operators.items[0].incident_share.available);
    CHECK(s.drop_rate.available);near(s.drop_rate.value,0);near(s.success_rate.value,100);
    free_analytics_summary(&s);++checks;
}

static void defensive(void)
{
    CallRecord r=record(0);CallCollection c=collection(&r,1,false),bad;
    AnalyticsSummary s={0};StatisticsTable t={0};
    CHECK(generate_analytics_summary(NULL,&s)==CALL_ERROR_ARGUMENT);
    CHECK(generate_analytics_summary(&c,NULL)==CALL_ERROR_ARGUMENT);
    CHECK(analyse_calls_by(&c,(GroupDimension)99,&t)==CALL_ERROR_ARGUMENT);
    CHECK(analyse_calls_by(NULL,GROUP_CITY,&t)==CALL_ERROR_ARGUMENT);
    CHECK(analyse_calls_by(&c,GROUP_CITY,NULL)==CALL_ERROR_ARGUMENT);
    for(int i=0;i<10;++i) {
        r=record(0);bad=c;
        switch(i) {
        case 0:bad.count=2;break;
        case 1:bad.records=NULL;break;
        case 2:bad.dataset_type=(DatasetType)9;break;
        case 3:r.call_status=(CallStatus)9;break;
        case 4:r.duration_seconds=NAN;break;
        case 5:r.signal_strength_dbm=INFINITY;break;
        case 6:memset(r.city,'x',sizeof r.city);break;
        case 7:r.operator_name[0]='\0';break;
        case 8:bad.attempts_complete=true;break;
        default:bad.capacity=SIZE_MAX;break;
        }
        CHECK(generate_analytics_summary(&bad,&s)!=CALL_OK && s.operators.items==NULL && s.total_calls==0);
        CHECK(calculate_total_calls(&bad)==0 && errno==EINVAL);
        CHECK(!calculate_success_rate(&bad).available && errno==EINVAL);
        free_analytics_summary(&s);++checks;
    }
    r=record(0);r.call_status=SUCCESS;CHECK(generate_analytics_summary(&c,&s)==CALL_ERROR_DATA);
    r=record(0);CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    { GroupStatistics *owned=s.operators.items;CHECK(generate_analytics_summary(&c,&s)==CALL_ERROR_ARGUMENT);CHECK(s.operators.items==owned); }
    CHECK(analyse_calls_by(&c,GROUP_CITY,&t)==CALL_OK);
    CHECK(analyse_calls_by(&c,GROUP_CITY,&t)==CALL_ERROR_ARGUMENT);
    free_statistics_table(&t);free_statistics_table(NULL);free_analytics_summary(&s);free_analytics_summary(NULL);
    CHECK(calculate_total_calls(NULL)==0 && errno==EINVAL);++checks;
}
static void diag(size_t row,const ValidationResult *result,void *context)
{ (void)row; (void)result; (void)context; }
static void integration(void)
{
    const char *names[]={"semantic_mixed","header_only","synthetic","duplicates","synthetic_reject"};
    const size_t expected[]={2,0,3,1,1};
    for(size_t i=0;i<5;++i) {
        char path[128];CallCollection c={0};ParsingStats p;AnalyticsSummary s={0};
        CsvLoadOptions o=call_csv_defaults();o.diagnostic=diag;
        if(i==2 || i==4){o.dataset_type=DATASET_SYNTHETIC_ATTEMPTS;o.attempts_complete=true;}
        (void)snprintf(path,sizeof path,"tests/fixtures/%s.csv",names[i]);
        CHECK(load_call_records(path,&o,&c,&p,NULL,0)==CALL_OK);
        CHECK(generate_analytics_summary(&c,&s)==CALL_OK && s.total_calls==expected[i]);
        CHECK(s.rates_eligible==(i==2));
        free_call_records(&c); /* summary remains independent */
        if(expected[i]) CHECK(s.operators.items[0].key[0]);
        free_analytics_summary(&s);++checks;
    }
}
#ifdef CALL_ANALYTICS_TESTING
static size_t allocation_index, fail_at=SIZE_MAX, live;
void *analytics_test_realloc(void *p,size_t n)
{
    void *q;bool fresh=p==NULL;
    if(allocation_index++==fail_at)return NULL;
    q=realloc(p,n);if(q && fresh)++live;return q;
}
void analytics_test_free(void *p){if(p){CHECK(live>0);--live;}free(p);}
#ifdef CSV_PARSER_TESTING
static size_t parser_index,parser_fail=SIZE_MAX,parser_live;
void *csv_test_realloc(void *p,size_t n){void *q;bool fresh=p==NULL;if(parser_index++==parser_fail)return NULL;q=realloc(p,n);if(q&&fresh)++parser_live;return q;}
void *csv_test_calloc(size_t n,size_t z){void *p;if(parser_index++==parser_fail)return NULL;p=calloc(n,z);if(p)++parser_live;return p;}
void csv_test_free(void *p){if(p){CHECK(parser_live>0);--parser_live;}free(p);}
size_t csv_test_read(void *p,size_t n,size_t z,FILE *f){return fread(p,n,z,f);}
int csv_test_error(FILE *f){return ferror(f);}
int csv_test_close(FILE *f){return fclose(f);}
#endif
static void growth_and_faults(void)
{
    size_t n=2500;CallRecord *r=calloc(n,sizeof *r),*copy;CallCollection c;bool finished=false;
    CHECK(r);for(size_t i=0;i<n;++i){r[i]=record(i);(void)snprintf(r[i].tower_id,sizeof r[i].tower_id,"T%zu",i);}
    copy=malloc(n*sizeof *copy);CHECK(copy);memcpy(copy,r,n*sizeof *copy);c=collection(r,n,false);
    CHECK(live==0);
    for(size_t failure=0;failure<100;++failure){
        AnalyticsSummary s={0};CallError error;
        allocation_index=0;fail_at=failure;
        error=generate_analytics_summary(&c,&s);
        if(error==CALL_OK){
            CHECK(s.towers.count==n && s.tower_networks.count==n);
            reconcile(&s.towers,n,n);free_analytics_summary(&s);
            CHECK(live==0);printf("Analytics allocation failure positions exercised: %zu\n",failure);finished=true;break;
        }
        CHECK(error==CALL_ERROR_MEMORY && s.towers.items==NULL && s.total_calls==0);
        CHECK(live==0 && memcmp(r,copy,n*sizeof *r)==0);free_analytics_summary(&s);++checks;
    }
    CHECK(finished);fail_at=SIZE_MAX;free(r);free(copy);
#ifdef CSV_PARSER_TESTING
    finished=false;
    for(size_t failure=0;failure<100;++failure){
        CsvLoadOptions o=call_csv_defaults();CallCollection imported={0};AnalyticsSummary s={0};ParsingStats p;CallError error;
        o.diagnostic=diag;parser_index=0;parser_fail=failure;
        error=load_call_records("tests/fixtures/growth.csv",&o,&imported,&p,NULL,0);
        if(error==CALL_OK){CHECK(generate_analytics_summary(&imported,&s)==CALL_OK);free_analytics_summary(&s);free_call_records(&imported);CHECK(parser_live==0 && live==0);printf("Pipeline parser allocation failure positions exercised: %zu\n",failure);finished=true;break;}
        CHECK(error==CALL_ERROR_MEMORY && parser_live==0 && live==0);free_call_records(&imported);++checks;
    }
    CHECK(finished);parser_fail=SIZE_MAX;
    /* Exercise every analytics failure with a real parser-owned source too. */
    finished=false;
    for(size_t failure=0;failure<100;++failure){
        CsvLoadOptions o=call_csv_defaults();CallCollection imported={0};AnalyticsSummary s={0};ParsingStats p;CallError error;
        o.diagnostic=diag;fail_at=SIZE_MAX;
        CHECK(load_call_records("tests/fixtures/growth.csv",&o,&imported,&p,NULL,0)==CALL_OK);
        allocation_index=0;fail_at=failure;
        error=generate_analytics_summary(&imported,&s);
        CHECK(error==CALL_OK || error==CALL_ERROR_MEMORY);
        if(error!=CALL_OK)CHECK(s.operators.items==NULL && s.total_calls==0);
        CHECK(imported.count==2500 && imported.records[0].call_status==DROPPED);
        free_analytics_summary(&s);free_call_records(&imported);
        CHECK(live==0 && parser_live==0);
        if(error==CALL_OK){printf("Pipeline analytics allocation failure positions exercised: %zu\n",failure);finished=true;break;}
        ++checks;
    }
    CHECK(finished);fail_at=SIZE_MAX;
#endif
}
#endif
int main(void)
{
    original_fixture();simulated_fixture();temporal_and_boundaries();distinct_and_composites();defensive();integration();
#ifdef CALL_ANALYTICS_TESTING
    growth_and_faults();CHECK(live==0);
#ifdef CSV_PARSER_TESTING
    CHECK(parser_live==0);
#endif
#endif
    printf("PASS: %zu analytics checks/groups\n",checks);return 0;
}
