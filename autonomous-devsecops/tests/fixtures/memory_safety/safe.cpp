#include <memory>
#include <array>
void reset_new() { int *p = new int; delete p; p = new int; *p = 2; delete p; }
void reset_null() { int *p = new int; delete p; p = nullptr; delete p; }
void reset_array() { int *p = new int[4]; delete[] p; p = new int[4]; p[0]=1; delete[] p; }
int raii() { auto p = std::make_unique<int>(1); std::array<int,4> a{}; a.at(3)=*p; return a.at(3); }
