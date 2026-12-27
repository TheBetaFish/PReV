#ifndef PREV_H
#define PREV_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PREV_VERSION "0.1.0"
#define PREV_MAX_SEGS 32

struct image;

struct segment {
	char name[17];
	uint64_t vmaddr, vmsize, fileoff, filesize;
	uint32_t prot, flags;
};

struct dep {
	const char *name;	/* install name as recorded in the binary */
	struct image *img;	/* NULL when builtin or missing */
	bool builtin, weak, reexport, reported;
};

struct image {
	struct image *next;
	char *path;		/* host path, canonical */
	const uint8_t *file;	/* the x86_64 slice, mapped read-only */
	uint64_t size;
	uint32_t filetype, mhflags;
	uint64_t vmbase;	/* preferred address of the Mach-O header */
	uint64_t vmlo, vmhi;
	intptr_t slide;		/* actual = preferred + slide */
	struct segment seg[PREV_MAX_SEGS];
	unsigned nseg;
	struct dep *dep;
	unsigned ndep;
	const char **rpath;
	unsigned nrpath;
	const uint8_t *trie;
	uint64_t triesize;
	const uint8_t *info, *chained;	/* struct dyld_info_command; fixups blob */
	uint64_t chainedsize;
	uint64_t entryoff;
	bool has_main, inited;
	/* thread-local storage template */
	uint8_t *tls_init;
	uint64_t tls_filesz, tls_memsz;
	void *tls_key;
};

/* util */
void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void dbg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void *xcalloc(size_t n, size_t sz);
char *xstrdup(const char *s);
extern bool prev_debug, prev_checking;
extern unsigned prev_missing_count;

/* image.c */
extern struct image *images, *main_image;
struct image *image_load_main(const char *path);
void image_protect_all(void);
void image_run_inits(struct image *img, int argc, char **argv, char **envp, char **apple);
void *image_export(struct image *img, const char *name);
bool image_needs_trap(void);
static inline void *image_addr(const struct image *img, uint64_t vmaddr)
{
	return (void *)(uintptr_t)(vmaddr + (uint64_t)img->slide);
}

/* fixups.c */
void image_fixup(struct image *img);
void stubs_seal(void);

/* tlv.c */
void tlv_setup(struct image *img);

/* trap.c */
void trap_install(void);

/* builtin.c */
void builtin_init(void);
bool builtin_dylib(const char *install_name);
void *builtin_symbol(const char *name);
void builtin_list(void);

/* set by main.c, read by the libSystem shims */
extern int guest_argc;
extern char **guest_argv;
extern const char *guest_exe, *prev_self;
#endif
