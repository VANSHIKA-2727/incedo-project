#include "call_validator.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
static size_t checks;
static CallRecord base(void)
{
    CallRecord r = {0};
    strcpy(r.call_id,"SIM1"); strcpy(r.timestamp,"2025-09-29 22:19:27");
    strcpy(r.operator_name,"MTN"); strcpy(r.calling_number,"PRIVATE_CALLER");
    strcpy(r.called_number,"PRIVATE_CALLEE"); strcpy(r.tower_id,"Tower A");
    strcpy(r.city,"Any city"); strcpy(r.drop_reason,"weak_signal");
    strcpy(r.network_type,"4G"); r.duration_seconds=320; r.signal_strength_dbm=-102;
    r.call_status=DROPPED; return r;
}
static void expect(const CallRecord *r, const ValidationConfig *c, ValidationSeverity severity)
{
    ValidationResult result=validate_call_record(r,c);
    CHECK(result.severity==severity);
    CHECK((severity==VALIDATION_VALID)==(result.issue_count==0));
    CHECK(strstr(result.message,"PRIVATE")==NULL);
    CHECK(strstr(result.field,"PRIVATE")==NULL);
    ++checks;
}
int main(void)
{
    ValidationConfig c=call_validation_defaults(), bad;
    CallRecord r=base();
    const char *valid[]={"2024-02-29 00:00:00","2000-02-29 23:59:59","0001-01-01 00:00:00","9999-12-31 23:59:59"};
    const char *invalid[]={"2023-02-29 00:00:00","1900-02-29 00:00:00","2100-02-29 00:00:00",
        "0000-01-01 00:00:00","2025-00-01 00:00:00","2025-13-01 00:00:00",
        "2025-04-31 00:00:00","2025-01-00 00:00:00","2025-01-32 00:00:00",
        "2025-01-01 24:00:00","2025-01-01 00:60:00","2025-01-01 00:00:60",
        "2025/01/01 00:00:00","2025-01-01T00:00:00","2025-1-01 00:00:00","", "x"};
    expect(&r,&c,VALIDATION_VALID);
    for(size_t i=0;i<sizeof valid/sizeof valid[0];++i) { r=base(); strcpy(r.timestamp,valid[i]); expect(&r,&c,VALIDATION_VALID); }
    for(size_t i=0;i<sizeof invalid/sizeof invalid[0];++i) { r=base(); strcpy(r.timestamp,invalid[i]); expect(&r,&c,VALIDATION_INVALID); }
    r=base(); memcpy(r.timestamp,"2025-01-01 00:00:00Z",20); expect(&r,&c,VALIDATION_INVALID);
    for(size_t i=0;i<3;++i) {
        r=base(); char *field=i==0?r.operator_name:i==1?r.network_type:r.drop_reason;
        strcpy(field,"Future"); expect(&r,&c,VALIDATION_WARNING);
        c.reject_unknown_categories=true; expect(&r,&c,VALIDATION_INVALID); c.reject_unknown_categories=false;
        field[0]='\0'; expect(&r,&c,VALIDATION_INVALID);
    }
    { const char *const custom[]={"Future"}; r=base(); strcpy(r.operator_name,"Future");
      bad=c; bad.operators=custom; bad.operator_count=1; bad.reject_unknown_categories=true; expect(&r,&bad,VALIDATION_VALID); }
    r=base(); bad=c; bad.operators=NULL; bad.operator_count=0; expect(&r,&bad,VALIDATION_WARNING);
    bad.reject_unknown_categories=true; expect(&r,&bad,VALIDATION_INVALID);
    for(int status=SUCCESS;status<=FAILED;++status) {
        r=base(); r.call_status=(CallStatus)status;
        expect(&r,&c,status==DROPPED?VALIDATION_VALID:VALIDATION_WARNING);
        r.drop_reason[0]='\0'; expect(&r,&c,status==DROPPED?VALIDATION_INVALID:VALIDATION_VALID);
    }
    r=base(); r.call_status=(CallStatus)99; expect(&r,&c,VALIDATION_INVALID);
    { double duration[]={0,86400,86401,-1,NAN,INFINITY,-INFINITY};
      for(size_t i=0;i<7;++i) { r=base(); r.duration_seconds=duration[i]; expect(&r,&c,i<2?VALIDATION_VALID:i==2?VALIDATION_WARNING:VALIDATION_INVALID); } }
    { double signals[]={-150,0,-150.1,0.1,NAN,INFINITY,-INFINITY};
      for(size_t i=0;i<7;++i) { r=base(); r.signal_strength_dbm=signals[i]; expect(&r,&c,i<2?VALIDATION_VALID:i<4?VALIDATION_WARNING:VALIDATION_INVALID); } }
    r=base(); bad=c; bad.duration_warning_seconds=10; r.duration_seconds=11; expect(&r,&bad,VALIDATION_WARNING);
    bad=c; bad.minimum_signal_dbm=-100; bad.maximum_signal_dbm=-80; expect(&r,&bad,VALIDATION_WARNING);
    r=base(); expect(NULL,&c,VALIDATION_INVALID); expect(&r,NULL,VALIDATION_INVALID);
    bad=c; bad.minimum_signal_dbm=1; expect(&r,&bad,VALIDATION_INVALID);
    bad=c; bad.maximum_signal_dbm=NAN; expect(&r,&bad,VALIDATION_INVALID);
    bad=c; bad.duration_warning_seconds=-1; expect(&r,&bad,VALIDATION_INVALID);
    bad=c; bad.operators=NULL; expect(&r,&bad,VALIDATION_INVALID);
    { const char *const null_entry[]={NULL}; bad=c; bad.networks=null_entry; bad.network_count=1; expect(&r,&bad,VALIDATION_INVALID); }
    /* Exercise every bounded field both empty and completely unterminated. */
    for(size_t i=0;i<9;++i) {
        char *fields[9]; size_t sizes[]={65,20,33,33,33,65,129,65,17};
        r=base(); fields[0]=r.call_id; fields[1]=r.timestamp; fields[2]=r.operator_name;
        fields[3]=r.calling_number; fields[4]=r.called_number; fields[5]=r.tower_id;
        fields[6]=r.city; fields[7]=r.drop_reason; fields[8]=r.network_type;
        fields[i][0]='\0'; expect(&r,&c,VALIDATION_INVALID);
        memset(fields[i],'X',sizes[i]); expect(&r,&c,VALIDATION_INVALID);
    }
    r=base(); strcpy(r.call_id,"PRIVATE\nINJECT"); strcpy(r.operator_name,"PRIVATE_CALLER"); expect(&r,&c,VALIDATION_WARNING);
    r=base(); strcpy(r.city," \t\r\n"); expect(&r,&c,VALIDATION_INVALID);
    r=base(); strcpy(r.operator_name,"Future"); r.duration_seconds=-1;
    { ValidationResult result=validate_call_record(&r,&c); CHECK(result.severity==VALIDATION_INVALID && result.code==ISSUE_DURATION && result.issue_count==2); ++checks; }
    r=base(); strcpy(r.operator_name,"Future"); strcpy(r.network_type,"6G"); r.signal_strength_dbm=-999;
    { ValidationResult result=validate_call_record(&r,&c); CHECK(result.severity==VALIDATION_WARNING && result.code==ISSUE_CATEGORY && result.issue_count==3); ++checks; }
    r=base(); { CallRecord before=r; for(int i=0;i<100;++i) expect(&r,&c,VALIDATION_VALID); CHECK(memcmp(&before,&r,sizeof r)==0); }
    printf("PASS: %zu validator checks\n",checks);
    return 0;
}
