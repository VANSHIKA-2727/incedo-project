struct Node { int value; };
void deleted_write() { int *p = new int; delete p; *p = 1; }
int deleted_array() { int *p = new int[4]; delete[] p; return p[1]; }
int deleted_field() { Node *p = new Node; delete p; return p->value; }
void twice_delete() { int *p = new int; delete p; delete p; }
void twice_array() { int *p = new int[4]; delete[] p; delete[] p; }
int bad_index() { int a[4]; a[4] = 9; return a[-1]; }
