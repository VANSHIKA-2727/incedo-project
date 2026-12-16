#include <stdlib.h>
void reuse(void) { int *p = malloc(sizeof(int)); free(p); p = malloc(sizeof(int)); if (p) { *p = 1; free(p); } }
void clear_owner(void) { int *p = malloc(sizeof(int)); free(p); p = NULL; free(p); }
int valid_bounds(void) { int a[4]; a[0] = 1; a[3] = 2; return a[3]; }
void independent(void) { int *p = malloc(sizeof(int)); int *q = malloc(sizeof(int)); free(p); if(q) { *q = 1; free(q); } }
