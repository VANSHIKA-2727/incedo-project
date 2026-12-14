#define _POSIX_C_SOURCE 200809L
#include "call_analytics.h"
#include "csv_parser.h"
#include "call_report.h"
#include "report_files.h"
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void help(void)
{
    puts("Telecom Call Analytics 0.5.0\n"
         "Usage: call_analytics --input PATH [--format terminal|json|csv|all]\n"
         "  --output PATH       new single terminal/JSON file; otherwise stdout\n"
         "  --output-dir PATH   new directory for CSV set or all formats (required)\n"
         "  --top N             terminal groups per dimension, default 10 (0 allowed)\n"
         "  --dataset-type dropped-only|synthetic-attempts  default dropped-only\n"
         "  --complete-attempts  explicit synthetic-only completeness assertion\n"
         "  --no-color          accepted; reports never use ANSI color\n"
         "  --help | --version  standalone informational commands\n"
         "No overwrites (--force unsupported). CSV/JSON always contain all groups.\n"
         "Exits: 0 clean success; 2 usage; 3 import; 4 analytics; 5 output;\n"
         "       6 reports generated with rejected/warning records.");
}
static void diagnostic(size_t row,const ValidationResult *result,void *context)
{
    size_t *count=context;
    if((*count)++<20)fprintf(stderr,"row %zu severity %d: %s: %s\n",row,(int)result->severity,result->field,result->message);
}
static bool number(const char *s,size_t *out)
{
    size_t n=0;if(!*s)return false;
    for(;*s;++s){size_t digit;if(*s<'0' || *s>'9')return false;digit=(size_t)(*s-'0');
        if(n>(SIZE_MAX-digit)/10)return false;n=n*10+digit;}
    *out=n;return true;
}
int main(int argc,char **argv)
{
    const char *input=NULL,*output=NULL,*directory=NULL,*format="terminal";
    unsigned int seen=0;CallReportOptions report=call_report_defaults();
    CsvLoadOptions options=call_csv_defaults();CallCollection c={0};AnalyticsSummary s={0};
    ParsingStats stats;char error[256];size_t diagnostics=0;int exit_code=0;ReportFormat selected;CallError report_error=CALL_ERROR_IO;
    if(argc==2 && !strcmp(argv[1],"--help")){help();return 0;}
    if(argc==2 && !strcmp(argv[1],"--version")){puts("call_analytics 0.5.0; report schema 1.0.0");return 0;}
    for(int i=1;i<argc;++i){
        const char *arg=argv[i],*value=NULL;unsigned int flag=0;bool needs=true;
        if(!strcmp(arg,"--input"))flag=1;
        else if(!strcmp(arg,"--output"))flag=2;
        else if(!strcmp(arg,"--output-dir"))flag=4;
        else if(!strcmp(arg,"--format"))flag=8;
        else if(!strcmp(arg,"--top"))flag=16;
        else if(!strcmp(arg,"--dataset-type"))flag=32;
        else if(!strcmp(arg,"--complete-attempts")){flag=64;needs=false;}
        else if(!strcmp(arg,"--no-color")){flag=128;needs=false;}
        else goto usage;
        if(seen&flag)goto usage;seen|=flag;
        if(needs){if(i+1>=argc || !argv[i+1][0] || !strncmp(argv[i+1],"--",2))goto usage;value=argv[++i];}
        switch(flag){
        case 1:input=value;break;case 2:output=value;break;case 4:directory=value;break;case 8:format=value;break;
        case 16:if(!number(value,&report.top_k))goto usage;break;
        case 32:if(!strcmp(value,"dropped-only"))options.dataset_type=DATASET_DROPPED_ONLY;
            else if(!strcmp(value,"synthetic-attempts"))options.dataset_type=DATASET_SYNTHETIC_ATTEMPTS;else goto usage;break;
        case 64:options.attempts_complete=true;break;default:break;
        }
    }
    if(!input || (output && directory) || (options.attempts_complete && options.dataset_type!=DATASET_SYNTHETIC_ATTEMPTS))goto usage;
    if(!strcmp(format,"terminal"))selected=REPORT_TERMINAL;
    else if(!strcmp(format,"json"))selected=REPORT_JSON;
    else if(!strcmp(format,"csv") || !strcmp(format,"all")){selected=REPORT_CSV;if(!directory || output)goto usage;}
    else goto usage;
    if(directory && selected!=REPORT_CSV)goto usage;
    /* Failed pipes become checked stream errors rather than killing cleanup. */
    (void)signal(SIGPIPE,SIG_IGN);
    options.diagnostic=diagnostic;options.diagnostic_context=&diagnostics;
    if(load_call_records(input,&options,&c,&stats,error,sizeof error)!=CALL_OK){
        fprintf(stderr,"Input/import failed: %s\n",error);return 3;
    }
    if(generate_analytics_summary(&c,&s)!=CALL_OK){fprintf(stderr,"Analytics failed\n");exit_code=4;goto cleanup;}
    if(directory){if(!publish_report_directory(directory,!strcmp(format,"all"),input,&s,&report,&report_error))exit_code=5;}
    else if(output){if(!publish_report_file(output,selected,input,&s,&report,&report_error))exit_code=5;}
    else{
        report_error=write_call_report_with_options(stdout,selected,input,&s,&report);
        if(report_error!=CALL_OK)exit_code=5;
        if(fflush(stdout)!=0)exit_code=5;
        if(fclose(stdout)!=0)exit_code=5;
    }
    if(exit_code==5){
        if(report_error==CALL_ERROR_DATA)fprintf(stderr,"Report rejected: unsupported UTF-8 or inconsistent analytics data.\n");
        else if(report_error==CALL_ERROR_LIMIT)fprintf(stderr,"Report rejected: safe formatting limit exceeded.\n");
        else fprintf(stderr,"Report generation/publication failed; destination must be new and writable.\n");
    }
    else if(stats.invalid_records || stats.warning_records || diagnostics){
        fprintf(stderr,"Reports generated with data-quality diagnostics: rejected=%zu warning_rows=%zu diagnostics=%zu\n",stats.invalid_records,stats.warning_records,diagnostics);
        exit_code=6;
    }
cleanup:
    free_analytics_summary(&s);free_call_records(&c);return exit_code;
usage:
    fprintf(stderr,"Invalid CLI arguments. Run --help.\n");return 2;
}
