#include "call_report.h"
#include "call_analytics.h"
#include <float.h>
#include <locale.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL report line %d: %s\n",__LINE__,#x);exit(1);} } while(0)
static size_t checks;
#ifdef CALL_REPORT_TESTING
static size_t writes,fail_at=SIZE_MAX;
size_t report_test_write(const void *p,size_t size,size_t count,FILE *f)
{if(writes++==fail_at)return 0;return fwrite(p,size,count,f);}
#endif
static CallRecord record(void)
{
    CallRecord r={0};strcpy(r.call_id,"SIM");strcpy(r.timestamp,"2024-02-29 23:00:00");
    strcpy(r.operator_name,"MTN");strcpy(r.city,"Lagos");strcpy(r.tower_id,"T1");strcpy(r.network_type,"4G");
    strcpy(r.drop_reason,"weak_signal");strcpy(r.calling_number,"PRIVATE_CALLER");strcpy(r.called_number,"PRIVATE_CALLEE");
    r.call_status=DROPPED;r.duration_seconds=0;r.signal_strength_dbm=-95;return r;
}
static size_t render(AnalyticsSummary *s,ReportFormat format,CallReportOptions o,char *out,size_t cap)
{
    FILE *f=tmpfile();size_t n;CHECK(f);
    CHECK(write_call_report_with_options(f,format,"/private/SECRET/source.csv",s,&o)==CALL_OK);
    CHECK(fflush(f)==0);rewind(f);n=fread(out,1,cap-1,f);CHECK(!ferror(f));out[n]=0;CHECK(fclose(f)==0);
    CHECK(!strstr(out,"PRIVATE_CALLER") && !strstr(out,"PRIVATE_CALLEE") && !strstr(out,"SECRET"));++checks;return n;
}
int main(void)
{
    CallRecord r=record();CallCollection c={0};AnalyticsSummary s={0},empty={0};CallReportOptions o=call_report_defaults();
    char a[65536],b[65536];FILE *f;
    c.records=&r;c.count=c.capacity=1;
    CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    for(int format=REPORT_TERMINAL;format<=REPORT_JSON;++format){
        render(&s,(ReportFormat)format,o,a,sizeof a);render(&s,(ReportFormat)format,o,b,sizeof b);CHECK(!strcmp(a,b));
    }
    render(&s,REPORT_JSON,o,a,sizeof a);CHECK(strstr(a,"\"schema_version\":\"1.0.0\""));
    CHECK(strstr(a,"\"value\":0,\"available\":true") && strstr(a,"\"value\":null,\"available\":false"));
    CHECK(strstr(a,"-95") && !strstr(a,"NaN") && !strstr(a,"Infinity"));++checks;
    for(size_t table=0;table<CALL_REPORT_CSV_TABLES;++table){o.csv_table=table;render(&s,REPORT_CSV,o,a,sizeof a);CHECK(strchr(a,'\n'));}
    o=call_report_defaults();o.top_k=0;render(&s,REPORT_TERMINAL,o,a,sizeof a);CHECK(strstr(a,"displayed=0 total_groups=1") && strstr(a,"truncated=true"));
    o.top_k=SIZE_MAX;render(&s,REPORT_TERMINAL,o,a,sizeof a);CHECK(strstr(a,"displayed=1 total_groups=1"));
    for(int format=0;format<3;++format)render(&empty,(ReportFormat)format,o,a,sizeof a);
    f=tmpfile();CHECK(f);
    CHECK(write_call_report(NULL,REPORT_JSON,"x",&s)==CALL_ERROR_ARGUMENT);
    CHECK(write_call_report(f,(ReportFormat)9,"x",&s)==CALL_ERROR_ARGUMENT);
    CHECK(write_call_report(f,REPORT_JSON,NULL,&s)==CALL_ERROR_ARGUMENT);
    CHECK(write_call_report(f,REPORT_JSON,"x",NULL)==CALL_ERROR_ARGUMENT);
    o.csv_table=12;CHECK(write_call_report_with_options(f,REPORT_JSON,"x",&s,&o)==CALL_ERROR_ARGUMENT);
    CHECK(write_call_report_with_options(f,REPORT_JSON,"x",&s,NULL)==CALL_ERROR_ARGUMENT);
    {double old=s.signal.mean.value;s.signal.mean.value=NAN;CHECK(write_call_report(f,REPORT_JSON,"x",&s)==CALL_ERROR_DATA);s.signal.mean.value=old;}
    s.total_calls=2;CHECK(write_call_report(f,REPORT_JSON,"x",&s)==CALL_ERROR_DATA);s.total_calls=1;
    s.operators.items[0].part_count=5;CHECK(write_call_report(f,REPORT_JSON,"x",&s)==CALL_ERROR_DATA);s.operators.items[0].part_count=1;
    {char old=s.cities.items[0].parts[0][0];s.cities.items[0].parts[0][0]=(char)0xff;
      CHECK(write_call_report(f,REPORT_JSON,"x",&s)==CALL_ERROR_DATA);s.cities.items[0].parts[0][0]=old;}
    {char saved[CALL_GROUP_KEY_CAPACITY];memcpy(saved,s.cities.items[0].parts[0],sizeof saved);
     memset(s.cities.items[0].parts[0],'x',sizeof saved);
     CHECK(write_call_report(f,REPORT_JSON,"x",&s)==CALL_ERROR_DATA);
     memcpy(s.cities.items[0].parts[0],saved,sizeof saved);}
    CHECK(ftell(f)==0);CHECK(fclose(f)==0);++checks;
    f=fopen("tests/fixtures/normal.csv","rb");CHECK(f);
    CHECK(write_call_report(f,REPORT_JSON,"x",&s)==CALL_ERROR_IO);CHECK(fclose(f)==0);++checks;
    /* Large aggregate counts are serialized exactly without fabricating a huge
     * record array or performing overflow-prone count additions. */
    s.total_calls=s.dropped_calls=SIZE_MAX;
    s.duration.observations=s.dropped_duration.observations=s.signal.observations=SIZE_MAX;
    {
        StatisticsTable *all[]={&s.operators,&s.cities,&s.towers,&s.networks,&s.drop_reasons,&s.hours,&s.dates,
            &s.operator_cities,&s.operator_networks,&s.tower_networks,&s.reason_networks};
        for(size_t i=0;i<11;++i){GroupStatistics *g=&all[i]->items[0];g->total_calls=g->dropped_calls=SIZE_MAX;
            g->duration.observations=g->duration_before_drop.observations=g->signal.observations=SIZE_MAX;}
    }
    o=call_report_defaults();render(&s,REPORT_JSON,o,a,sizeof a);
    {char count[32];(void)snprintf(count,sizeof count,"%zu",SIZE_MAX);CHECK(strstr(a,count));}
    free_analytics_summary(&s);
    strcpy(r.operator_name,"=SUM(1,2)");strcpy(r.city,"\t@evil\r\n\"\\é");
    CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
    o=call_report_defaults();render(&s,REPORT_JSON,o,a,sizeof a);CHECK(strstr(a,"=SUM(1,2)") && strstr(a,"\\u0009@evil\\u000d\\u000a\\\"\\\\é"));
    o.csv_table=1;render(&s,REPORT_CSV,o,a,sizeof a);CHECK(strstr(a,"\"'=SUM(1,2)\""));
    o.csv_table=2;render(&s,REPORT_CSV,o,a,sizeof a);CHECK(strstr(a,"\"'\t@evil\r\n\"\"\\é\""));
    {AnalyticsSummary before=s;render(&s,REPORT_JSON,o,a,sizeof a);CHECK(!memcmp(&before,&s,sizeof s));}
    {
        const char *invalid[]={"\xc0\xaf","\xed\xa0\x80","\xf4\x90\x80\x80","\xe2\x82"};
        for(size_t i=0;i<4;++i){f=tmpfile();CHECK(f);CHECK(write_call_report(f,REPORT_JSON,invalid[i],&s)==CALL_ERROR_DATA);CHECK(ftell(f)==0);CHECK(fclose(f)==0);++checks;}
    }
#ifdef CALL_REPORT_TESTING
    writes=0;fail_at=SIZE_MAX;render(&s,REPORT_JSON,o,a,sizeof a);
    size_t positions=writes;
    /* Every write operation in representative JSON, then representative CSV and
     * terminal. The writer stops after the first failure, no report allocations. */
    for(int format=0;format<3;++format){
        writes=0;fail_at=SIZE_MAX;render(&s,(ReportFormat)format,o,a,sizeof a);positions=writes;
        for(size_t i=0;i<positions;++i){writes=0;fail_at=i;f=tmpfile();CHECK(f);
            CHECK(write_call_report_with_options(f,(ReportFormat)format,"/private/SECRET/source.csv",&s,&o)==CALL_ERROR_IO);CHECK(fclose(f)==0);}
        printf("Report injected write positions format %d: %zu\n",format,positions);checks+=positions;
    }
    fail_at=SIZE_MAX;
#endif
    free_analytics_summary(&s);
    /* Locale-independent formatting: test a decimal-comma locale if installed. */
    {const char *locales[]={"de_DE.UTF-8","fr_FR.UTF-8","de_DE","fr_FR"};bool tested=false;
     for(size_t i=0;i<4;++i)if(setlocale(LC_NUMERIC,locales[i])){
        r=record();r.duration_seconds=3.25;CHECK(generate_analytics_summary(&c,&s)==CALL_OK);
        o=call_report_defaults();render(&s,REPORT_JSON,o,a,sizeof a);CHECK(strstr(a,"3.25"));free_analytics_summary(&s);tested=true;break;}
     CHECK(setlocale(LC_NUMERIC,"C")!=NULL);printf("Decimal-comma locale test: %s\n",tested?"executed":"not available (skipped)");}
    printf("PASS: %zu reporting checks/write-failure positions\n",checks);return 0;
}
