/* Mapping Mach-O images: parsing, dependency search, exports, initialisers. */
#include <sys/mman.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "macho.h"
#include "prev.h"

struct image *images, *main_image;
static struct image **images_tail = &images;
static bool loading_done;

static uint32_t be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}
static uint64_t be64(const uint8_t *p)
{
	return (uint64_t)be32(p) << 32 | be32(p + 4);
}

/* Map the file and narrow it to the x86_64 slice. */
static void open_slice(struct image *img)
{
	struct stat st;
	int fd = open(img->path, O_RDONLY | O_CLOEXEC);

	if (fd < 0 || fstat(fd, &st) < 0)
		die("%s: %s", img->path, strerror(errno));
	if (!S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(struct mach_header_64))
		die("%s: not a Mach-O file", img->path);
	uint64_t size = (uint64_t)st.st_size;
	const uint8_t *f = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (f == MAP_FAILED)
		die("%s: mmap: %s", img->path, strerror(errno));
	close(fd);

	uint32_t magic = be32(f);
	if (magic == FAT_MAGIC_BE || magic == FAT_MAGIC64_BE) {
		uint64_t n = be32(f + 4), rec = magic == FAT_MAGIC_BE ? 20 : 32;
		uint64_t off = 0, len = 0;
		if (n > 64 || 8 + n * rec > size)
			die("%s: malformed universal header", img->path);
		for (uint64_t i = 0; i < n; i++) {
			const uint8_t *a = f + 8 + i * rec;
			if (be32(a) != CPU_X86_64)
				continue;
			off = rec == 20 ? be32(a + 8) : be64(a + 8);
			len = rec == 20 ? be32(a + 12) : be64(a + 16);
			break;
		}
		if (len == 0)
			die("%s: universal binary has no x86_64 slice", img->path);
		if (off > size || len > size - off || (off & 7) ||
		    len < sizeof(struct mach_header_64))
			die("%s: malformed universal header", img->path);
		f += off;
		size = len;
	}
	const struct mach_header_64 *mh = (const void *)f;
	if (mh->magic == MH_MAGIC_32)
		die("%s: 32-bit Mach-O is not supported", img->path);
	if (mh->magic != MH_MAGIC_64)
		die("%s: not a Mach-O file", img->path);
	if (mh->cputype == CPU_ARM64)
		die("%s: arm64-only binary; PReV runs x86_64 code natively and does not emulate",
		    img->path);
	if (mh->cputype != CPU_X86_64)
		die("%s: unsupported CPU type 0x%x", img->path, mh->cputype);
	img->file = f;
	img->size = size;
	img->filetype = mh->filetype;
	img->mhflags = mh->flags;
}

static const void *blob(struct image *img, uint64_t off, uint64_t len)
{
	if (off > img->size || len > img->size - off)
		die("%s: load command points outside the file", img->path);
	return img->file + off;
}

static const char *lc_string(struct image *img, const struct load_command *lc, uint32_t off)
{
	if (off >= lc->cmdsize ||
	    !memchr((const char *)lc + off, 0, lc->cmdsize - off))
		die("%s: malformed string in load command", img->path);
	return (const char *)lc + off;
}

static void add_dep(struct image *img, const struct load_command *lc)
{
	const struct dylib_command *d = (const void *)lc;
	img->dep = realloc(img->dep, (img->ndep + 1) * sizeof(*img->dep));
	if (!img->dep)
		die("out of memory");
	img->dep[img->ndep++] = (struct dep){
		.name = lc_string(img, lc, d->name_off),
		.weak = lc->cmd == LC_LOAD_WEAK_DYLIB,
		.reexport = lc->cmd == LC_REEXPORT_DYLIB,
	};
}

/* Walk load commands; fn is called for each one, already bounds-checked. */
static void each_command(struct image *img,
    void (*fn)(struct image *, const struct load_command *))
{
	const struct mach_header_64 *mh = (const void *)img->file;
	uint64_t off = sizeof(*mh), end = off + mh->sizeofcmds;

	if (end > img->size)
		die("%s: truncated load commands", img->path);
	for (uint32_t i = 0; i < mh->ncmds; i++) {
		const struct load_command *lc = (const void *)(img->file + off);
		if (end - off < sizeof(*lc) || lc->cmdsize < sizeof(*lc) ||
		    (lc->cmdsize & 7) || lc->cmdsize > end - off)
			die("%s: malformed load command %u", img->path, i);
		fn(img, lc);
		off += lc->cmdsize;
	}
}

static void need(struct image *img, const struct load_command *lc, size_t n)
{
	if (lc->cmdsize < n)
		die("%s: load command 0x%x is too short", img->path, lc->cmd);
}

static void parse_command(struct image *img, const struct load_command *lc)
{
	switch (lc->cmd) {
	case LC_SEGMENT_64: {
		const struct segment_command_64 *s = (const void *)lc;
		need(img, lc, sizeof(*s));
		if (s->nsects > (lc->cmdsize - sizeof(*s)) / sizeof(struct section_64))
			die("%s: malformed segment", img->path);
		if (s->vmsize == 0)
			s = NULL;
		else if (s->filesize == 0 && s->initprot == 0 && s->vmaddr == 0)
			return;		/* __PAGEZERO */
		if (img->nseg == PREV_MAX_SEGS)
			die("%s: too many segments", img->path);
		struct segment *g = &img->seg[img->nseg++];
		if (!s)			/* keep the index: fixups count segments */
			return;
		if (s->filesize > s->vmsize || (s->vmaddr & 0xfff) ||
		    s->vmaddr + s->vmsize < s->vmaddr || s->vmsize > 1ull << 40)
			die("%s: malformed segment", img->path);
		blob(img, s->fileoff, s->filesize);
		memcpy(g->name, s->segname, 16);
		g->vmaddr = s->vmaddr;
		g->vmsize = (s->vmsize + 0xfff) & ~0xfffull;
		g->fileoff = s->fileoff;
		g->filesize = s->filesize;
		g->prot = s->initprot & 7;
		g->flags = s->flags;
		break;
	}
	case LC_LOAD_DYLIB: case LC_LOAD_WEAK_DYLIB: case LC_REEXPORT_DYLIB:
	case LC_LOAD_UPWARD_DYLIB: case LC_LAZY_LOAD_DYLIB:
		need(img, lc, sizeof(struct dylib_command));
		add_dep(img, lc);
		break;
	case LC_RPATH:
		need(img, lc, sizeof(struct rpath_command));
		img->rpath = realloc(img->rpath, (img->nrpath + 1) * sizeof(char *));
		if (!img->rpath)
			die("out of memory");
		img->rpath[img->nrpath++] =
		    lc_string(img, lc, ((const struct rpath_command *)lc)->path_off);
		break;
	case LC_DYLD_INFO: case LC_DYLD_INFO_ONLY: {
		const struct dyld_info_command *d = (const void *)lc;
		need(img, lc, sizeof(*d));
		img->info = (const uint8_t *)d;
		if (d->export_size) {
			img->trie = blob(img, d->export_off, d->export_size);
			img->triesize = d->export_size;
		}
		break;
	}
	case LC_DYLD_EXPORTS_TRIE: case LC_DYLD_CHAINED_FIXUPS: {
		const struct linkedit_data_command *d = (const void *)lc;
		need(img, lc, sizeof(*d));
		const uint8_t *p = blob(img, d->dataoff, d->datasize);
		if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
			img->trie = p;
			img->triesize = d->datasize;
		} else {
			img->chained = p;
			img->chainedsize = d->datasize;
		}
		break;
	}
	case LC_SYMTAB: {
		const struct symtab_command *d = (const void *)lc;
		need(img, lc, sizeof(*d));
		img->syms = blob(img, d->symoff, (uint64_t)d->nsyms * sizeof(struct nlist_64));
		img->strs = blob(img, d->stroff, d->strsize);
		img->nsyms = d->nsyms;
		img->strsize = d->strsize;
		break;
	}
	case LC_DYSYMTAB: {
		const struct dysymtab_command *d = (const void *)lc;
		need(img, lc, sizeof *d);
		if (d->nindirectsyms)
			img->indirect = blob(img, d->indirectsymoff, (uint64_t)d->nindirectsyms * 4);
		img->nindirect = d->nindirectsyms;
		img->relocs = d->nextrel || d->nlocrel;
		break;
	}
	case LC_MAIN:
		need(img, lc, sizeof(struct entry_point_command));
		img->entryoff = ((const struct entry_point_command *)lc)->entryoff;
		img->has_main = true;
		break;
	case LC_UNIXTHREAD: {		/* what Go's linker writes */
		const struct thread_command *t = (const void *)lc;
		need(img, lc, sizeof *t);
		if (t->flavor != x86_THREAD_STATE64)
			die("%s: unknown thread state", img->path);
		img->entryoff = t->reg[16];	/* rip: an address, made relative later */
		img->unixthread = true;
		break;
	}
	}
}

static void map_segments(struct image *img)
{
	bool found = false;

	img->vmlo = UINT64_MAX;
	for (unsigned i = 0; i < img->nseg; i++) {
		struct segment *s = &img->seg[i];
		if (!s->vmsize)
			continue;
		if (s->vmaddr < img->vmlo)
			img->vmlo = s->vmaddr;
		if (s->vmaddr + s->vmsize > img->vmhi)
			img->vmhi = s->vmaddr + s->vmsize;
		if (s->fileoff == 0 && s->filesize) {
			img->vmbase = s->vmaddr;
			found = true;
		}
		for (unsigned j = 0; j < i; j++) {
			struct segment *t = &img->seg[j];
			if (s->vmaddr < t->vmaddr + t->vmsize &&
			    t->vmaddr < s->vmaddr + s->vmsize)
				die("%s: overlapping segments", img->path);
		}
	}
	if (!found)
		die("%s: no segment maps the Mach-O header", img->path);

	uint64_t span = img->vmhi - img->vmlo;
	bool fixed = img->filetype == MH_EXECUTE && !(img->mhflags & MH_PIE);
	/* Without fixed placement, this is only a hint, so it can't clobber anything. */
	void *want = (void *)(uintptr_t)(fixed ? img->vmlo : 0);
	void *p = mmap(want, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		die("%s: cannot reserve %llu bytes: %s", img->path,
		    (unsigned long long)span, strerror(errno));
	if (fixed && p != want)
		die("%s: not position independent and %p is already in use",
		    img->path, want);
	img->slide = (intptr_t)((uintptr_t)p - img->vmlo);

	for (unsigned i = 0; i < img->nseg; i++) {
		struct segment *s = &img->seg[i];
		if (!s->vmsize)
			continue;
		void *a = image_addr(img, s->vmaddr);
		/* Writable until fixups are done; image_protect_all() tightens it. */
		if (mprotect(a, s->vmsize, PROT_READ | PROT_WRITE) < 0)
			die("%s: mprotect: %s", img->path, strerror(errno));
		memcpy(a, img->file + s->fileoff, s->filesize);
		dbg("  %-16s %p +0x%llx", s->name, a, (unsigned long long)s->vmsize);
	}
}

bool image_has(const struct image *img, uint64_t vmaddr, uint64_t size)
{
	for (unsigned i = 0; i < img->nseg; i++) {
		const struct segment *s = &img->seg[i];
		if (vmaddr >= s->vmaddr && vmaddr - s->vmaddr <= s->vmsize &&
		    size <= s->vmsize - (vmaddr - s->vmaddr))
			return true;
	}
	return false;
}

void image_protect_all(void)
{
	for (struct image *img = images; img; img = img->next)
		for (unsigned i = 0; i < img->nseg; i++) {
			struct segment *s = &img->seg[i];
			uint32_t prot = s->prot;
			if (!s->vmsize)
				continue;
			if (s->flags & SG_READ_ONLY)
				prot &= ~(uint32_t)PROT_WRITE;
			if (mprotect(image_addr(img, s->vmaddr), s->vmsize, (int)prot) < 0)
				die("%s: mprotect: %s", img->path, strerror(errno));
		}
}

static struct image *image_open(const char *path);

static char *join(const char *dir_of, const char *dir, const char *rest)
{
	char buf[PATH_MAX];
	int n;
	if (dir_of) {
		const char *slash = strrchr(dir_of, '/');
		n = snprintf(buf, sizeof buf, "%.*s/%s",
		    slash ? (int)(slash - dir_of) : 1, slash ? dir_of : ".", rest);
	} else
		n = snprintf(buf, sizeof buf, "%s/%s", dir, rest);
	return n < 0 || (size_t)n >= sizeof buf ? NULL : xstrdup(buf);
}

/* Expand a leading @executable_path/ or @loader_path/. */
static char *expand(struct image *loader, const char *name)
{
	if (!strncmp(name, "@executable_path/", 17))
		return join(main_image->path, NULL, name + 17);
	if (!strncmp(name, "@loader_path/", 13))
		return join(loader->path, NULL, name + 13);
	if (!strcmp(name, "@executable_path"))
		return join(main_image->path, NULL, ".");
	if (!strcmp(name, "@loader_path"))
		return join(loader->path, NULL, ".");
	return xstrdup(name);
}

static struct image *try_open(char *path)
{
	struct image *img = NULL;
	if (path && access(path, R_OK) == 0)
		img = image_open(path);
	free(path);
	return img;
}

/*
 * Libraries PReV ships as real macOS dylibs (see tools/build-runtime.sh).
 * They sit next to prev in a build tree, or in ../lib/prev once installed.
 */
/* Path of a file that comes with PReV, or NULL. The caller frees it. */
char *runtime_file(const char *file)
{
	const char *env = getenv("PREV_RUNTIME");
	const char *rel[] = { "runtime/%s", "../lib/prev/%s" };
	char b[64];

	for (int i = 0; i < 2; i++) {
		snprintf(b, sizeof b, rel[i], file);
		char *p = env && *env ? join(NULL, env, file) : join(prev_self, NULL, b);
		if (p && !access(p, R_OK))
			return p;
		free(p);
	}
	return NULL;
}
static struct image *open_runtime(const char *file)
{
	return try_open(runtime_file(file));
}

static struct image *unwind_image;

/* On macOS the unwinder is part of libSystem; ours is loaded when first needed. */
void *unwinder_symbol(const char *name)
{
	static bool tried;

	if (strncmp(name, "__Unwind_", 9) && strncmp(name, "_unw_", 5) &&
	    strncmp(name, "___register_frame", 17) && strncmp(name, "___deregister_frame", 19) &&
	    strcmp(name, "___gcc_personality_v0"))
		return NULL;
	if (!tried && !loading_done) {
		tried = true;
		if (!(unwind_image = open_runtime("libunwind.dylib")))
			dbg("runtime/libunwind.dylib not found");
	}
	return unwind_image ? image_export(unwind_image, name) : NULL;
}

static struct image *find_dylib(struct image *img, const char *name)
{
	struct image *r;

	if (!strncmp(name, "@rpath/", 7)) {
		struct image *who[2] = { img, main_image == img ? NULL : main_image };
		for (int w = 0; w < 2 && who[w]; w++)
			for (unsigned i = 0; i < who[w]->nrpath; i++) {
				char *dir = expand(who[w], who[w]->rpath[i]);
				r = dir ? try_open(join(NULL, dir, name + 7)) : NULL;
				free(dir);
				if (r)
					return r;
			}
		return NULL;
	}
	const char *root = getenv("PREV_ROOT");
	if (name[0] == '/' && root && *root &&
	    (r = try_open(join(NULL, root, name + 1))))
		return r;
	if (!strcmp(name, "/usr/lib/libc++.1.dylib") || !strcmp(name, "/usr/lib/libc++abi.dylib"))
		return open_runtime("libc++.1.dylib");	/* holds both */
	return try_open(expand(img, name));
}

static struct image *image_open(const char *path)
{
	char real[PATH_MAX];
	struct image *img;

	if (!realpath(path, real))
		die("%s: %s", path, strerror(errno));
	for (img = images; img; img = img->next)
		if (!strcmp(img->path, real))
			return img;

	img = xcalloc(1, sizeof *img);
	img->path = xstrdup(real);
	if (!main_image)
		main_image = img;
	dbg("loading %s", real);
	open_slice(img);
	if (img != main_image && img->filetype != MH_DYLIB)
		die("%s: not a dynamic library", img->path);
	each_command(img, parse_command);
	map_segments(img);
	*images_tail = img;	/* registered first, so cycles terminate */
	images_tail = &img->next;

	for (unsigned i = 0; i < img->ndep; i++) {
		struct dep *d = &img->dep[i];
		if ((d->builtin = builtin_dylib(d->name)))
			continue;
		/* If it's missing, resolve() complains once a symbol needs it. */
		if (!(d->img = find_dylib(img, d->name)))
			dbg("%s: %s not found", img->path, d->name);
	}
	return img;
}

struct image *image_load_main(const char *path)
{
	struct image *img = image_open(path);
	if (img->filetype != MH_EXECUTE)
		die("%s: not an executable (file type %u)", path, img->filetype);
	if (img->has_main)
		img->unixthread = false;
	else if (img->unixthread && img->entryoff >= img->vmbase)
		img->entryoff -= img->vmbase;
	else
		die("%s: no entry point", path);
	if (img->entryoff >= img->vmhi - img->vmbase)
		die("%s: entry point outside the image", path);
	/* Binding can append the unwinder to the list; it then gets its turn too. */
	for (img = images; img; img = img->next)
		image_fixup(img);
	loading_done = true;
	for (img = images; img; img = img->next)
		tlv_setup(img);
	return main_image;
}

/* ---- exports ---- */

static bool uleb(const uint8_t **p, const uint8_t *end, uint64_t *out)
{
	uint64_t v = 0;
	for (unsigned shift = 0; *p < end && shift < 64; shift += 7) {
		uint8_t b = *(*p)++;
		v |= (uint64_t)(b & 0x7f) << shift;
		if (!(b & 0x80)) {
			*out = v;
			return true;
		}
	}
	return false;
}

static void *export_depth(struct image *img, const char *name, int depth)
{
	const uint8_t *start = img->trie, *end = start + img->triesize, *p = start;
	const char *s = name;
	uint64_t len, flags, v;

	if (depth > 16)
		return NULL;
	/* Every edge consumes a character, except in malformed tries: cap the walk. */
	for (int hops = 0; start && p < end && hops < 4096; hops++) {
		if (!uleb(&p, end, &len) || len > (uint64_t)(end - p))
			break;
		if (!*s) {
			if (!len)
				break;
			if (!uleb(&p, end, &flags) || !uleb(&p, end, &v))
				break;
			if (flags & EXPORT_REEXPORT) {
				if (v == 0 || v > img->ndep || !memchr(p, 0, (size_t)(end - p)))
					break;
				struct dep *d = &img->dep[v - 1];
				const char *as = *p ? (const char *)p : name;
				return d->builtin ? builtin_symbol(as) :
				    d->img ? export_depth(d->img, as, depth + 1) : NULL;
			}
			if ((flags & EXPORT_KIND_MASK) == EXPORT_KIND_ABSOLUTE)
				return (void *)(uintptr_t)v;
			if (v >= img->vmhi - img->vmbase)
				break;
			/* For stub-and-resolver exports the stub itself is callable. */
			return image_addr(img, img->vmbase + v);
		}
		p += len;
		if (p >= end)
			break;
		unsigned kids = *p++;
		bool hit = false;
		while (kids--) {
			const uint8_t *z = p < end ? memchr(p, 0, (size_t)(end - p)) : NULL;
			if (!z)
				return NULL;
			size_t n = (size_t)(z - p);
			hit = n && !strncmp((const char *)p, s, n);
			p = z + 1;
			if (!uleb(&p, end, &v))
				return NULL;
			if (hit) {
				if (v >= img->triesize)
					return NULL;
				s += n;
				p = start + v;
				break;
			}
		}
		if (!hit)
			break;
	}
	for (unsigned i = 0; i < img->ndep; i++) {
		struct dep *d = &img->dep[i];
		void *r;
		if (d->reexport && (r = d->builtin ? builtin_symbol(name) :
		    d->img ? export_depth(d->img, name, depth + 1) : NULL))
			return r;
	}
	return NULL;
}

void *image_export(struct image *img, const char *name)
{
	return export_depth(img, name, 0);
}

/* ---- initialisers ---- */

typedef void (*init_fn)(int, char **, char **, char **);
static struct { int argc; char **argv, **envp, **apple; } ia;

static void run_init_sections(struct image *img, const struct load_command *lc)
{
	if (lc->cmd != LC_SEGMENT_64)
		return;
	const struct segment_command_64 *g = (const void *)lc;
	const struct section_64 *s = (const void *)(g + 1);
	for (uint32_t i = 0; i < g->nsects; i++, s++) {
		uint32_t type = s->flags & SECTION_TYPE;
		if (type != S_MOD_INIT_FUNC_POINTERS && type != S_INIT_FUNC_OFFSETS)
			continue;
		if (!image_has(img, s->addr, s->size))
			die("%s: malformed initialiser section", img->path);
		void *a = image_addr(img, s->addr);
		if (type == S_MOD_INIT_FUNC_POINTERS)
			for (uint64_t k = 0; k < s->size / 8; k++)
				((init_fn *)a)[k](ia.argc, ia.argv, ia.envp, ia.apple);
		else
			for (uint64_t k = 0; k < s->size / 4; k++)
				((init_fn)image_addr(img, img->vmbase + ((uint32_t *)a)[k]))
				    (ia.argc, ia.argv, ia.envp, ia.apple);
	}
}

static void init_image(struct image *img)
{
	if (img->inited)
		return;
	img->inited = true;
	for (unsigned i = 0; i < img->ndep; i++)
		if (img->dep[i].img)
			init_image(img->dep[i].img);
	each_command(img, run_init_sections);
}

void image_run_inits(struct image *img, int argc, char **argv, char **envp, char **apple)
{
	ia.argc = argc; ia.argv = argv; ia.envp = envp; ia.apple = apple;
	if (unwind_image)
		init_image(unwind_image);
	init_image(img);
}

void *image_section(struct image *img, const char *seg, const char *sect, uintptr_t *size)
{
	const struct mach_header_64 *mh = (const void *)img->file;
	const uint8_t *p = (const uint8_t *)(mh + 1);

	*size = 0;
	for (uint32_t i = 0; i < mh->ncmds; i++) {	/* validated when loaded */
		const struct segment_command_64 *g = (const void *)p;
		p += g->cmdsize;
		if (g->cmd != LC_SEGMENT_64 || strncmp(g->segname, seg, 16))
			continue;
		const struct section_64 *s = (const void *)(g + 1);
		for (uint32_t j = 0; j < g->nsects; j++, s++) {
			if (strncmp(s->sectname, sect, 16) || !image_has(img, s->addr, s->size))
				continue;
			*size = s->size;
			return image_addr(img, s->addr);
		}
	}
	return NULL;
}

const char *image_nearest_symbol(struct image *img, uint64_t vmaddr, uint64_t *at)
{
	const char *best = NULL;
	for (uint32_t i = 0; i < img->nsyms; i++) {
		struct nlist_64 n;
		memcpy(&n, (const uint8_t *)img->syms + i * sizeof n, sizeof n);
		if ((n.type & N_STAB) || (n.type & N_TYPE) != N_SECT || n.value > vmaddr ||
		    (best && n.value < *at) || n.strx >= img->strsize)
			continue;
		const char *s = img->strs + n.strx;
		if (*s && memchr(s, 0, img->strsize - n.strx)) {
			best = s;
			*at = n.value;
		}
	}
	return best;
}

/* Does any executable segment contain a `syscall` instruction? False positives are fine. */
bool image_needs_trap(void)
{
	for (struct image *img = images; img; img = img->next)
		for (unsigned i = 0; i < img->nseg; i++) {
			struct segment *s = &img->seg[i];
			if ((s->prot & PROT_EXEC) && s->filesize > 1 &&
			    memmem(img->file + s->fileoff, s->filesize, "\x0f\x05", 2))
				return true;
		}
	return false;
}
