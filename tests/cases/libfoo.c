#include <stdio.h>
int foo_value = 5;
int *foo_ptr = &foo_value;
_Thread_local int foo_tls = 9;
__attribute__((constructor)) static void init(void) { puts("libfoo init"); foo_value++; }
int foo_add(int a) { return a + foo_value; }
__attribute__((weak)) int foo_weak(void) { return 1; }
int foo_call_weak(void) { return foo_weak(); }
