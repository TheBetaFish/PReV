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
void prev_enter_unixthread(void *entry, void *sp) __attribute__((noreturn));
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

static void say(const char *what, const char *fmt, va_list ap)
{
	/* One write, so that lines from different threads don't mix. */
	char b[1024];
	int e = errno;
	size_t n = (size_t)snprintf(b, sizeof b, "prev: %s", what);
	int m = vsnprintf(b + n, sizeof b - n - 1, fmt, ap);
	n += m < 0 ? 0 : (size_t)m < sizeof b - n - 1 ? (size_t)m : sizeof b - n - 2;
	b[n++] = '\n';
	fwrite(b, 1, n, stderr);
	errno = e;
}
void dbg(const char *fmt, ...)
{
	va_list ap;
	if (!prev_debug)
		return;
	va_start(ap, fmt);
	say("", fmt, ap);
	va_end(ap);
}
void warn(const char *fmt, ...)
{
	va_list ap;
	const char *off = getenv("PREV_WARN");
	if (off && !strcmp(off, "0"))
		return;
	va_start(ap, fmt);
	say("warning: ", fmt, ap);
	va_end(ap);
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
	      "  PREV_DEBUG=1    explain what the loader is doing\n"
	      "  PREV_WARN=0     hide warnings about things PReV only pretends to do\n", f);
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

	commpage_setup();
	thread_setup();
	stubs_seal();
	image_protect_all();
	if (image_needs_trap())
		trap_install();

	int (*entry)(int, char **, char **, char **) =
	    (int (*)(int, char **, char **, char **))image_addr(img, img->vmbase + img->entryoff);
	dbg("entering %s at %p", guest_exe, (void *)entry);
	/*
	 * macOS puts these on the stack one after the other: argc, argv, NULL,
	 * environment, NULL, apple, NULL. Go finds the program's path by walking
	 * off the end of argv, so the order matters for every kind of program.
	 */
	size_t nenv = 0, k = 0;
	while (environ[nenv])
		nenv++;
	uint64_t *raw = __builtin_alloca(((size_t)guest_argc + nenv + 8) * sizeof *raw);
	uint64_t *sp = (uint64_t *)(((uintptr_t)raw + 15) & ~(uintptr_t)15);
	sp[k++] = (uint64_t)guest_argc;
	for (int a = 0; a < guest_argc; a++)
		sp[k++] = (uint64_t)(uintptr_t)guest_argv[a];
	sp[k++] = 0;
	char **envp = (char **)&sp[k];
	for (size_t e = 0; e < nenv; e++)
		sp[k++] = (uint64_t)(uintptr_t)environ[e];
	sp[k++] = 0;
	char **applev = (char **)&sp[k];
	sp[k++] = (uint64_t)(uintptr_t)apple;
	sp[k++] = 0;
	guest_argv = (char **)&sp[1];

	errno = 0;
	image_run_inits(img, guest_argc, guest_argv, envp, applev);
	if (img->unixthread)
		prev_enter_unixthread((void *)entry, sp);
	exit(entry(guest_argc, guest_argv, envp, applev));
}
