#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#endif
#include "report_files.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef CLI_IO_TESTING
extern int cli_test_flush(FILE *);
extern int cli_test_close(FILE *);
extern int cli_test_linkat(int,const char *,int,const char *,int);
extern int cli_test_openat(int,const char *,int,mode_t);
extern void *cli_test_malloc(size_t);
extern void cli_test_free(void *);
extern int cli_test_unlinkat(int,const char *,int);
#define C_FLUSH cli_test_flush
#define C_CLOSE cli_test_close
#define C_LINK cli_test_linkat
#define C_OPEN cli_test_openat
#define C_MALLOC cli_test_malloc
#define C_FREE cli_test_free
#define C_UNLINK cli_test_unlinkat
#else
#define C_FLUSH fflush
#define C_CLOSE fclose
#define C_LINK linkat
#define C_OPEN openat
#define C_MALLOC malloc
#define C_FREE free
#define C_UNLINK unlinkat
#endif

typedef struct { char *storage; const char *leaf; int parent; } Destination;
static int destination(const char *path,Destination *d)
{
    size_t n=strlen(path);char *slash;
    d->parent=-1;d->storage=NULL;d->leaf=NULL;
    if(!n || n==SIZE_MAX)return 0;
    d->storage=C_MALLOC(n+1);if(!d->storage)return 0;
    memcpy(d->storage,path,n+1);slash=strrchr(d->storage,'/');
    if(slash){*slash=0;d->leaf=slash+1;d->parent=open(slash==d->storage?"/":d->storage,O_RDONLY|O_DIRECTORY);}
    else{d->leaf=d->storage;d->parent=open(".",O_RDONLY|O_DIRECTORY);}
    if(!*d->leaf || !strcmp(d->leaf,".") || !strcmp(d->leaf,"..") || d->parent<0){
        if(d->parent>=0)(void)close(d->parent);C_FREE(d->storage);d->storage=NULL;d->parent=-1;return 0;
    }
    return 1;
}
static int finish_destination(Destination *d)
{int ok=close(d->parent)==0;C_FREE(d->storage);return ok;}
/* Temporary files are in an already opened destination directory, O_EXCL and
 * O_NOFOLLOW. Exclusive hard-link publication is atomic for one file and cannot
 * replace any existing object, including symlinks/hard links to source. */
static int write_one(int directory,const char *name,ReportFormat format,const char *source,
                     const AnalyticsSummary *summary,const CallReportOptions *options,CallError *reason)
{
    char temp[80];int fd=-1;FILE *file;bool ok;
    for(unsigned int i=0;i<100;++i){
        int n=snprintf(temp,sizeof temp,".call-report-%ld-%u.tmp",(long)getpid(),i);
        if(n<0 || (size_t)n>=sizeof temp)return 0;
        fd=C_OPEN(directory,temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
        if(fd>=0)break;
        if(errno!=EEXIST)return 0;
    }
    if(fd<0)return 0;
    file=fdopen(fd,"wb");
    if(!file){(void)close(fd);(void)C_UNLINK(directory,temp,0);return 0;}
    {
        CallError error=write_call_report_with_options(file,format,source,summary,options);
        ok=error==CALL_OK;if(!ok)*reason=error;
    }
    if(C_FLUSH(file)!=0)ok=false;
    if(C_CLOSE(file)!=0)ok=false;
    if(ok && C_LINK(directory,temp,directory,name,0)!=0)ok=false;
    if(C_UNLINK(directory,temp,0)!=0){
        (void)C_UNLINK(directory,temp,0); /* one best-effort cleanup retry */
        if(ok)(void)C_UNLINK(directory,name,0);
        ok=false;
    }
    return ok?1:0;
}
int publish_report_file(const char *path,ReportFormat format,const char *source,
                        const AnalyticsSummary *summary,const CallReportOptions *options,CallError *reason)
{
    Destination d;int ok;
    if(!destination(path,&d))return 0;
    ok=write_one(d.parent,d.leaf,format,source,summary,options,reason);
    if(!finish_destination(&d))ok=0;
    return ok;
}
int publish_report_directory(const char *path,bool all,const char *source,
                             const AnalyticsSummary *summary,const CallReportOptions *options,CallError *reason)
{
    Destination d;int directory=-1,ok=1;size_t completed=0;char filenames[14][64];
    if(!destination(path,&d))return 0;
    if(mkdirat(d.parent,d.leaf,0700)!=0){(void)finish_destination(&d);return 0;}
    directory=openat(d.parent,d.leaf,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if(directory<0){(void)C_UNLINK(d.parent,d.leaf,AT_REMOVEDIR);(void)finish_destination(&d);return 0;}
    for(size_t i=0;i<CALL_REPORT_CSV_TABLES+(all?2u:0u);++i){
        CallReportOptions o=*options;ReportFormat format;int n;
        if(i<CALL_REPORT_CSV_TABLES){o.csv_table=i;format=REPORT_CSV;n=snprintf(filenames[completed],64,"%s.csv",call_report_table_name(i));}
        else if(i==CALL_REPORT_CSV_TABLES){format=REPORT_JSON;n=snprintf(filenames[completed],64,"analysis.json");}
        else{format=REPORT_TERMINAL;n=snprintf(filenames[completed],64,"summary.txt");}
        if(n<0 || n>=64 || !write_one(directory,filenames[completed],format,source,summary,&o,reason)){ok=0;break;}
        ++completed;
    }
    if(!ok)for(size_t i=0;i<completed;++i)if(C_UNLINK(directory,filenames[i],0)!=0)ok=0;
    if(close(directory)!=0)ok=0;
    if(!ok)(void)C_UNLINK(d.parent,d.leaf,AT_REMOVEDIR);
    if(!finish_destination(&d))ok=0;
    return ok;
}
