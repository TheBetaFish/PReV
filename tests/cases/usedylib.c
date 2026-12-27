/* A dylib found through @rpath: functions, data, TLS, init order, weak override. */
#include "check.h"
extern int foo_value, *foo_ptr;
extern _Thread_local int foo_tls;
int foo_add(int), foo_call_weak(void);
int foo_weak(void) { return 2; }
__attribute__((constructor)) static void init(void) { puts("main init"); }
int main(void)
{
	CHECK(foo_add(1) == 7 && foo_value == 6 && foo_ptr == &foo_value && foo_tls == 9);
	puts("ok");
	return 0;
}
