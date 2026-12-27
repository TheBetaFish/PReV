/* prev: run a macOS x86_64 executable. */
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/sysctl.h>
#endif
#include "darwin.h"
#include "prev.h"

extern char **environ;
bool prev_debug, prev_checking;
unsigned prev_missing_count;
int guest_argc;
char **guest_argv;
const char *guest_exe, *prev_self;

void die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fflush(stdout);
	fputs("prev: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
	_exit(127);	/* not exit(): guest atexit handlers must not run now */
}

void dbg(const char *fmt, ...)
{
	va_list ap;
	int e = errno;
	if (!prev_debug)
		return;
	va_start(ap, fmt);
	fputs("prev: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
	errno = e;
}

void *xcalloc(size_t n, size_t sz)
{
	void *p = calloc(n, sz);
	if (!p)
		die("out of memory");
	return p;
}

char *xstrdup(const char *s)
{
	char *p = strdup(s);
	if (!p)
		die("out of memory");
	return p;
}

static char *self_path(void)
{
	static char buf[PATH_MAX];
#ifdef __FreeBSD__
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1 };
	size_t n = sizeof buf;
	if (sysctl(mib, 4, buf, &n, NULL, 0) < 0)
		die("cannot find my own path: %s", strerror(errno));
#else
	ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
	if (n < 0)
		die("cannot find my own path: %s", strerror(errno));
	buf[n] = 0;
#endif
	return buf;
}

static void usage(FILE *f, int code)
{
	fputs("usage: prev [--argv0 NAME] [--] PROGRAM [ARG...]   run a macOS x86_64 program\n"
	      "       prev --check PROGRAM     list the libraries and symbols PReV lacks for it\n"
	      "       prev --symbols           list the symbols PReV provides\n"
	      "       prev --version\n"
	      "environment:\n"
	      "  PREV_ROOT=DIR   look for macOS libraries under DIR first\n"
	      "  PREV_DEBUG=1    explain what the loader is doing\n", f);
	exit(code);
}

int main(int argc, char **argv)
{
	const char *argv0 = NULL, *dbgenv = getenv("PREV_DEBUG");
	int i = 1;

	prev_debug = dbgenv && *dbgenv && strcmp(dbgenv, "0");
	builtin_init();
	for (; i < argc && argv[i][0] == '-'; i++) {
		if (!strcmp(argv[i], "--")) {
			i++;
			break;
		} else if (!strcmp(argv[i], "--argv0") && i + 1 < argc) {
			argv0 = argv[++i];
		} else if (!strcmp(argv[i], "--check")) {
			prev_checking = true;
		} else if (!strcmp(argv[i], "--symbols")) {
			builtin_list();
			return 0;
		} else if (!strcmp(argv[i], "--version")) {
			puts("prev " PREV_VERSION);
			return 0;
		} else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
			usage(stdout, 0);
		} else
			usage(stderr, 2);
	}
	if (i >= argc)
		usage(stderr, 2);

	prev_self = self_path();
	struct image *img = image_load_main(argv[i]);
	if (prev_checking) {
		if (!prev_missing_count)
			printf("%s: everything it links against is provided\n", argv[i]);
		return prev_missing_count != 0;
	}

	guest_exe = img->path;
	guest_argc = argc - i;
	guest_argv = argv + i;
	if (argv0)
		guest_argv[0] = (char *)argv0;
	libc_init();

	char *apple = xcalloc(1, strlen(guest_exe) + 32);
	sprintf(apple, "executable_path=%s", guest_exe);
	char *applev[] = { apple, NULL };

	stubs_seal();
	image_protect_all();
	if (image_needs_trap())
		trap_install();

	int (*entry)(int, char **, char **, char **) =
	    (int (*)(int, char **, char **, char **))image_addr(img, img->vmbase + img->entryoff);
	dbg("entering %s at %p", guest_exe, (void *)entry);
	errno = 0;
	image_run_inits(img, guest_argc, guest_argv, environ, applev);
	exit(entry(guest_argc, guest_argv, environ, applev));
}
