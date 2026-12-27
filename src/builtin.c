/* Name lookup for the built-in libSystem. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "darwin.h"
#include "prev.h"

static struct builtin *table;
static size_t count;

static int cmp(const void *a, const void *b)
{
	return strcmp(((const struct builtin *)a)->name, ((const struct builtin *)b)->name);
}

static void dyld_stub_binder(void) { die("dyld_stub_binder called, but everything is bound at load"); }
static void tlv_bootstrap(void) { die("thread-local variable used before setup"); }

void builtin_init(void)
{
	static const struct builtin core[] = {
		{ "dyld_stub_binder", (void *)dyld_stub_binder },
		{ "__tlv_bootstrap", (void *)tlv_bootstrap },
		{ NULL, NULL }
	};
	const struct builtin *src[] = { core, posix_builtins, thread_builtins, libc_builtins,
	    spawn_builtins, locale_builtins, runtime_builtins, framework_builtins,
	    net_builtins, kqueue_builtins, tty_builtins, unixapi_builtins, sysinfo_builtins,
	    dispatch_builtins, fsevents_builtins };

	for (int pass = 0; pass < 2; pass++) {
		count = 0;
		for (size_t i = 0; i < sizeof src / sizeof src[0]; i++)
			for (const struct builtin *b = src[i]; b->name; b++, count++)
				if (pass)
					table[count] = *b;
		if (!pass)
			table = xcalloc(count, sizeof *table);
	}
	qsort(table, count, sizeof *table, cmp);
}

bool builtin_dylib(const char *n)
{
	static const char *const names[] = {
		"/usr/lib/libSystem.B.dylib", "/usr/lib/libSystem.dylib", "/usr/lib/libc.dylib",
		"/usr/lib/libm.dylib", "/usr/lib/libpthread.dylib", "/usr/lib/libdl.dylib",
		"/usr/lib/libresolv.9.dylib", "/usr/lib/libresolv.dylib",
	};
	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
		if (!strcmp(n, names[i]))
			return true;
	return !strncmp(n, "/usr/lib/system/", 16) || framework_partial(n);
}

static void *find(const char *name)
{
	struct builtin key = { name, NULL }, *r = bsearch(&key, table, count, sizeof key, cmp);
	return r ? r->addr : NULL;
}

void *builtin_symbol(const char *name)
{
	/*
	 * Variant suffixes that only select conformance details. $INODE64 isn't
	 * among them: it changes struct layouts, so those names are listed in full.
	 */
	static const char *const suffix[] = { "$DARWIN_EXTSN", "$NOCANCEL", "$UNIX2003", "$1050" };
	const char *d = strchr(name, '$');
	void *r = find(name);
	char b[128];

	if (!r && (r = unwinder_symbol(name)))
		return r;
	if (r || !d || d == name || (size_t)(d - name) >= sizeof b)
		return r;
	for (size_t i = 0; i < sizeof suffix / sizeof suffix[0]; i++)
		if (!strncmp(d, suffix[i], strlen(suffix[i]))) {
			memcpy(b, name, (size_t)(d - name));
			b[d - name] = 0;
			return find(b);
		}
	return NULL;
}

void builtin_list(void)
{
	for (size_t i = 0; i < count; i++)
		puts(table[i].name);
}
