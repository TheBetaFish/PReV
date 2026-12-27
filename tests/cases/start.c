/* Startup: argv, environment, constructors, atexit, stdio, the macOS identity. */
#include "check.h"
#include <crt_externs.h>
#include <mach-o/dyld.h>
#include <mach/mach_time.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <unistd.h>
static int ctor;
__attribute__((constructor)) static void init(int argc, char **argv) { ctor = argc; (void)argv; }
static void bye(void) { puts("bye"); }
int main(int argc, char **argv, char **envp, char **apple)
{
	struct utsname u;
	char path[1024], ver[32];
	uint32_t n = sizeof path;
	size_t vn = sizeof ver;
	int cpus;
	CHECK(argc == 3 && ctor == 3 && !strcmp(argv[1], "one") && !strcmp(argv[2], "two words"));
	CHECK(!strcmp(getenv("PREV_TEST"), "yes") && envp[0]);
	CHECK(!strncmp(apple[0], "executable_path=/", 17));
	CHECK(*_NSGetArgc() == 3 && !strcmp((*_NSGetArgv())[1], "one"));
	CHECK(_NSGetExecutablePath(path, &n) == 0 && access(path, X_OK) == 0);
	CHECK(!strcmp(getprogname(), strrchr(argv[0], '/') + 1));
	CHECK(uname(&u) == 0 && !strcmp(u.sysname, "Darwin") && !strcmp(u.machine, "x86_64"));
	CHECK(!sysctlbyname("kern.osproductversion", ver, &vn, NULL, 0) && vn == strlen(ver) + 1);
	vn = sizeof cpus;
	CHECK(!sysctlbyname("hw.ncpu", &cpus, &vn, NULL, 0) && cpus == sysconf(_SC_NPROCESSORS_ONLN));
	uint64_t t = mach_absolute_time();
	usleep(2000);
	CHECK(mach_absolute_time() - t >= 2000000);
	atexit(bye);
	printf("%s %d %.2f %Lf\n", "hello", 42, 3.14159, 1.5L);
	return 7;
}
