#define _POSIX_C_SOURCE 200809L
#include "call_report.h"
#include "call_analytics.h"
#include "csv_parser.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static double now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(1);return (double)t.tv_sec+(double)t.tv_nsec/1e9;}
static void diag(size_t n,const ValidationResult *r,void *p){(void)n;(void)r;(void)p;}
static void output(ReportFormat format,size_t table,const AnalyticsSummary *s,bool sink)
{
    FILE *f=sink?fopen("/dev/null","wb"):tmpfile();CallReportOptions o=call_report_defaults();bool ok;
    if(!f)exit(1);o.csv_table=table;
    ok=write_call_report_with_options(f,format,"dropped_call_records.csv",s,&o)==CALL_OK;
    if(fflush(f))ok=false;if(fclose(f))ok=false;if(!ok)exit(1);
}
int main(int argc,char **argv)
{
    CallCollection c={0};AnalyticsSummary s={0};CsvLoadOptions o=call_csv_defaults();ParsingStats p;
    bool sink=argc==2 && !strcmp(argv[1],"--sink");double t[7];
    if(argc>2 || (argc==2 && !sink))return 2;
    o.diagnostic=diag;t[0]=now();
    if(load_call_records("data/dropped_call_records.csv",&o,&c,&p,NULL,0)!=CALL_OK)return 1;t[1]=now();
    if(generate_analytics_summary(&c,&s)!=CALL_OK){free_call_records(&c);return 1;}t[2]=now();
    output(REPORT_TERMINAL,0,&s,false);t[3]=now();output(REPORT_JSON,0,&s,sink);t[4]=now();
    for(size_t table=0;table<12;++table)output(REPORT_CSV,table,&s,false);t[5]=now();
    free_analytics_summary(&s);free_call_records(&c);t[6]=now();
    for(size_t i=0;i<6;++i)printf("%.9f,",t[i+1]-t[i]);printf("%.9f\n",t[6]-t[0]);return 0;
}
