#define _POSIX_C_SOURCE 200809L
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
/* Test-only environment switches; never compiled into production executable. */
static int fail(const char *kind)
{
    static size_t counts[6];
    const char *kinds[]={"flush","close","link","open","malloc","unlink"};
    const char *selected=getenv("TELECOM_TEST_FAIL_KIND"),*at=getenv("TELECOM_TEST_FAIL_AT");
    for(size_t i=0;i<6;++i)if(!strcmp(kind,kinds[i])){
        size_t index=counts[i]++;
        return selected && at && !strcmp(selected,kind) && index==(size_t)strtoull(at,NULL,10);
    }
    return 0;
}
int cli_test_flush(FILE *f){int result=fflush(f);if(fail("flush")){errno=EIO;return EOF;}return result;}
int cli_test_close(FILE *f){int result=fclose(f);if(fail("close")){errno=EIO;return EOF;}return result;}
int cli_test_linkat(int a,const char *b,int c,const char *d,int flags)
{if(fail("link")){errno=EIO;return -1;}return linkat(a,b,c,d,flags);}
int cli_test_openat(int a,const char *b,int flags,mode_t mode)
{if(fail("open")){errno=EIO;return -1;}return openat(a,b,flags,mode);}
static size_t cli_live, parser_live, analytics_live;
static void audit(void){if(cli_live || parser_live || analytics_live){fprintf(stderr,"Outstanding tracked pipeline allocation\n");abort();}}
static void init(void){static int initialized;if(!initialized){if(atexit(audit)!=0)abort();initialized=1;}}
void *cli_test_malloc(size_t n){void *p;init();if(fail("malloc"))return NULL;p=malloc(n);if(p)++cli_live;return p;}
void cli_test_free(void *p){if(p){if(!cli_live)abort();--cli_live;}free(p);}
static void *tracked_realloc(void *p,size_t n,size_t *live){bool fresh=p==NULL;void *q;init();q=realloc(p,n);if(q && fresh)++*live;return q;}
void *csv_test_realloc(void *p,size_t n){return tracked_realloc(p,n,&parser_live);}
void *csv_test_calloc(size_t n,size_t z){void *p;init();p=calloc(n,z);if(p)++parser_live;return p;}
void csv_test_free(void *p){if(p){if(!parser_live)abort();--parser_live;}free(p);}
size_t csv_test_read(void *p,size_t n,size_t z,FILE *f){return fread(p,n,z,f);}
int csv_test_error(FILE *f){return ferror(f);}
int csv_test_close(FILE *f){return fclose(f);}
void *analytics_test_realloc(void *p,size_t n){return tracked_realloc(p,n,&analytics_live);}
void analytics_test_free(void *p){if(p){if(!analytics_live)abort();--analytics_live;}free(p);}
int cli_test_unlinkat(int a,const char *b,int flags)
{if(fail("unlink")){errno=EIO;return -1;}return unlinkat(a,b,flags);}
