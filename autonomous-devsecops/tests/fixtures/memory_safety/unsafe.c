#include <stdlib.h>
struct Node { int value; };
void uaf_write(void) { int *p = malloc(sizeof(int)); free(p); *p = 1; }
int uaf_read(void) { int *p = malloc(4*sizeof(int)); free(p); return p[1]; }
int uaf_field(void) { struct Node *p = malloc(sizeof(*p)); free(p); return p->value; }
void double_release(void) { int *p = malloc(sizeof(int)); free(p); free(p); }
void oob_upper(void) { int a[4]; a[4] = 1; }
int oob_negative(void) { int a[4]; return a[-1]; }
