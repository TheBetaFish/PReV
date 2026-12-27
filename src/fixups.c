/*
 * Rebasing and binding, for both encodings in use: the opcode streams of
 * LC_DYLD_INFO and the pointer chains of LC_DYLD_CHAINED_FIXUPS.
 * Everything is bound eagerly.
 */
#include <sys/mman.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "macho.h"
#include "prev.h"

/* ---- stubs for functions we don't have ---- */

/*
 * An unresolved function gets a small stub that names itself when called, so
 * a program only fails if it really uses the missing piece.
 */
#define STUB_SIZE 32
static uint8_t *stub_page;
static size_t stub_used, stub_cap;

static void __attribute__((noreturn)) stub_called(const char *name)
{
	fflush(stdout);
	die("the program called %s, which PReV does not implement yet", name);
}

void stubs_seal(void)
{
	if (stub_page && mprotect(stub_page, stub_cap, PROT_READ | PROT_EXEC) < 0)
		die("mprotect stubs: %s", strerror(errno));
	stub_page = NULL;
}

static void *stub_make(const char *name)
{
	if (!stub_page || stub_used + STUB_SIZE > stub_cap) {
		stubs_seal();
		stub_cap = (size_t)sysconf(_SC_PAGESIZE);
		stub_used = 0;
		stub_page = mmap(NULL, stub_cap, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (stub_page == MAP_FAILED)
			die("mmap stubs: %s", strerror(errno));
	}
	uint8_t *p = stub_page + stub_used;
	void (*fn)(const char *) = stub_called;
	stub_used += STUB_SIZE;
	memcpy(p, "\x48\xbf", 2);		/* mov  rdi, name */
	memcpy(p + 2, &name, 8);
	memcpy(p + 10, "\x48\xb8", 2);		/* mov  rax, stub_called */
	memcpy(p + 12, &fn, 8);
	memcpy(p + 20, "\xff\xe0", 2);		/* jmp  rax */
	return p;
}

/* ---- symbol resolution ---- */

struct missing { struct missing *next; const char *name; void *stub; };
static struct missing *missing;

static uint64_t resolve(struct image *img, int64_t ordinal, const char *name, bool weak)
{
	void *a = NULL;

	if (ordinal > 0) {
		if ((uint64_t)ordinal > img->ndep)
			die("%s: bad library ordinal %lld for %s", img->path,
			    (long long)ordinal, name);
		struct dep *d = &img->dep[ordinal - 1];
		a = d->builtin ? builtin_symbol(name) : d->img ? image_export(d->img, name) : NULL;
		if (!d->img && !d->builtin) {
			weak |= d->weak;
			if (!weak && !prev_checking)
				die("%s needs %s, which PReV does not provide", img->path, d->name);
			if (!weak && !d->reported) {
				printf("missing library  %s\n", d->name);
				prev_missing_count++;
				d->reported = true;
			}
		}
	} else if (ordinal == 0) {
		a = image_export(img, name);
	} else if (ordinal == -1) {
		a = image_export(main_image, name);
	} else {		/* flat namespace (-2) and weak coalescing (-3) */
		for (struct image *i = images; i && !a; i = i->next)
			a = image_export(i, name);
		if (!a)
			a = builtin_symbol(name);
	}
	if (a)
		return (uint64_t)(uintptr_t)a;
	if (weak)
		return 0;
	/* Frameworks export much data, which a stub can't stand in for. */
	if (ordinal > 0 && framework_partial(img->dep[ordinal - 1].name) && !prev_checking)
		die("%s needs %s from %s, which PReV does not provide", img->path, name,
		    img->dep[ordinal - 1].name);

	for (struct missing *m = missing; m; m = m->next)
		if (!strcmp(m->name, name))
			return (uint64_t)(uintptr_t)m->stub;
	struct missing *m = xcalloc(1, sizeof *m);
	*m = (struct missing){ missing, name, stub_make(name) };
	missing = m;
	prev_missing_count++;
	if (prev_checking)
		printf("missing symbol   %s\n", name);
	else
		dbg("unresolved: %s", name);
	return (uint64_t)(uintptr_t)m->stub;
}

/* Location of an 8-byte fixup, or die if it isn't inside the segment. */
static uint64_t *slot(struct image *img, unsigned seg, uint64_t off)
{
	if (seg >= img->nseg || img->seg[seg].vmsize < 8 || off > img->seg[seg].vmsize - 8)
		die("%s: fixup outside its segment", img->path);
	return image_addr(img, img->seg[seg].vmaddr + off);
}

/* ---- LC_DYLD_INFO ---- */

struct cur { struct image *img; const uint8_t *p, *end; };

static uint64_t rd_uleb(struct cur *c)
{
	uint64_t v = 0;
	for (unsigned shift = 0;; shift += 7) {
		if (c->p >= c->end || shift > 63)
			die("%s: malformed fixup stream", c->img->path);
		uint8_t b = *c->p++;
		v |= (uint64_t)(b & 0x7f) << shift;
		if (!(b & 0x80))
			return v;
	}
}

static int64_t rd_sleb(struct cur *c)
{
	uint64_t v = 0;
	unsigned shift = 0;
	uint8_t b;
	do {
		if (c->p >= c->end || shift > 63)
			die("%s: malformed fixup stream", c->img->path);
		b = *c->p++;
		v |= (uint64_t)(b & 0x7f) << shift;
		shift += 7;
	} while (b & 0x80);
	if ((b & 0x40) && shift < 64)
		v |= ~0ull << shift;
	return (int64_t)v;
}

static struct cur stream(struct image *img, uint32_t off, uint32_t size)
{
	if (off > img->size || size > img->size - off)
		die("%s: fixup data outside the file", img->path);
	return (struct cur){ img, img->file + off, img->file + off + size };
}

/*
 * The opcodes count segments including __PAGEZERO, which we don't map; it is
 * always first in an executable that has one.
 */
static unsigned seg_index(struct image *img, unsigned n, bool pagezero)
{
	if (pagezero && n == 0)
		die("%s: fixup in __PAGEZERO", img->path);
	return pagezero ? n - 1 : n;
}

static void do_rebase(struct image *img, struct cur c, bool pz)
{
	unsigned seg = 0;
	uint64_t off = 0, n, skip;

	while (c.p < c.end) {
		uint8_t op = *c.p & 0xf0, imm = *c.p & 0x0f;
		c.p++;
		n = 0;
		skip = 0;
		switch (op) {
		case 0x00: return;
		case 0x10:
			if (imm != 1)
				die("%s: unsupported rebase type %u", img->path, imm);
			break;
		case 0x20: seg = seg_index(img, imm, pz); off = rd_uleb(&c); break;
		case 0x30: off += rd_uleb(&c); break;
		case 0x40: off += imm * 8u; break;
		case 0x50: n = imm; break;
		case 0x60: n = rd_uleb(&c); break;
		case 0x70: n = 1; skip = rd_uleb(&c); break;
		case 0x80: n = rd_uleb(&c); skip = rd_uleb(&c); break;
		default: die("%s: unknown rebase opcode 0x%x", img->path, op);
		}
		while (n--) {
			*slot(img, seg, off) += (uint64_t)img->slide;
			off += 8 + skip;
		}
	}
}

static void do_bind(struct image *img, struct cur c, bool pz, bool lazy, bool coalesce)
{
	unsigned seg = 0;
	uint64_t off = 0, n, skip;
	int64_t ordinal = coalesce ? -3 : 0, addend = 0;
	const char *name = NULL;
	bool weak = false;

	while (c.p < c.end) {
		uint8_t op = *c.p & 0xf0, imm = *c.p & 0x0f;
		c.p++;
		n = 0;
		skip = 0;
		switch (op) {
		case 0x00:
			if (!lazy)	/* only a separator in the lazy stream */
				return;
			break;
		case 0x10: ordinal = imm; break;
		case 0x20: ordinal = (int64_t)rd_uleb(&c); break;
		case 0x30: ordinal = imm ? (int8_t)(0xf0 | imm) : 0; break;
		case 0x40: {
			const uint8_t *z = memchr(c.p, 0, (size_t)(c.end - c.p));
			if (!z)
				die("%s: malformed bind stream", img->path);
			name = (const char *)c.p;
			c.p = z + 1;
			weak = imm & 1;
			break;
		}
		case 0x50:
			if (imm != 1)
				die("%s: unsupported bind type %u", img->path, imm);
			break;
		case 0x60: addend = rd_sleb(&c); break;
		case 0x70: seg = seg_index(img, imm, pz); off = rd_uleb(&c); break;
		case 0x80: off += rd_uleb(&c); break;
		case 0x90: n = 1; break;
		case 0xa0: n = 1; skip = rd_uleb(&c); break;
		case 0xb0: n = 1; skip = imm * 8u; break;
		case 0xc0: n = rd_uleb(&c); skip = rd_uleb(&c); break;
		default: die("%s: unknown bind opcode 0x%x", img->path, op);
		}
		if (!n)
			continue;
		if (!name)
			die("%s: bind without a symbol", img->path);
		/* Weak coalescing overrides an existing value only if someone defines it. */
		uint64_t v = resolve(img, ordinal, name, weak || coalesce);
		while (n--) {
			uint64_t *s = slot(img, seg, off);
			if (v || !coalesce)
				*s = v ? v + (uint64_t)addend : 0;
			off += 8 + skip;
		}
	}
}

/* ---- LC_DYLD_CHAINED_FIXUPS ---- */

static void chain_page(struct image *img, unsigned seg, uint64_t off, unsigned fmt,
    const uint64_t *binds, uint32_t nbinds)
{
	for (;;) {
		uint64_t *s = slot(img, seg, off), raw = *s;
		unsigned next = (raw >> 51) & 0xfff;

		if (raw >> 63) {
			uint32_t ord = raw & 0xffffff;
			if (ord >= nbinds)
				die("%s: chained bind out of range", img->path);
			*s = binds[ord] ? binds[ord] + ((raw >> 24) & 0xff) : 0;
		} else {
			uint64_t target = raw & 0xfffffffffull, high = (raw >> 36) & 0xff;
			if (fmt == CHAINED_PTR_64_OFFSET)
				target += img->vmbase;
			*s = (target + (uint64_t)img->slide) | high << 56;
		}
		if (!next)
			return;
		off += next * 4;
	}
}

static void do_chained(struct image *img, bool pz)
{
	const uint8_t *b = img->chained;
	uint64_t size = img->chainedsize;
	const struct chained_header *h = (const void *)b;
#define CHECK(cond) do { if (!(cond)) \
	die("%s: malformed chained fixups", img->path); } while (0)

	CHECK(size >= sizeof *h && h->version == 0);
	if (h->symbols_format)
		die("%s: compressed chained-fixup symbols are not supported", img->path);
	unsigned isz = h->imports_format == 1 ? 4 : h->imports_format == 2 ? 8 :
	    h->imports_format == 3 ? 16 : 0;
	CHECK(isz && h->imports_offset <= size && h->symbols_offset <= size &&
	    h->imports_count <= (size - h->imports_offset) / isz);

	uint64_t *binds = xcalloc(h->imports_count + 1, sizeof *binds);
	for (uint32_t i = 0; i < h->imports_count; i++) {
		const uint8_t *e = b + h->imports_offset + (uint64_t)i * isz;
		int64_t ordinal, addend = 0;
		uint64_t nameoff;
		bool weak;
		if (isz == 16) {
			uint64_t v;
			memcpy(&v, e, 8);
			memcpy(&addend, e + 8, 8);
			ordinal = (int16_t)(v & 0xffff);
			weak = v >> 16 & 1;
			nameoff = v >> 32;
		} else {
			uint32_t v;
			int32_t a32;
			memcpy(&v, e, 4);
			ordinal = (int8_t)(v & 0xff);
			/* Ordinals are unsigned except for the few special values. */
			if (ordinal < -3)
				ordinal = v & 0xff;
			weak = v >> 8 & 1;
			nameoff = v >> 9;
			if (isz == 8) {
				memcpy(&a32, e + 4, 4);
				addend = a32;
			}
		}
		CHECK(nameoff < size - h->symbols_offset);
		const char *name = (const char *)b + h->symbols_offset + nameoff;
		CHECK(memchr(name, 0, size - h->symbols_offset - nameoff));
		binds[i] = resolve(img, ordinal, name, weak);
		if (binds[i])
			binds[i] += (uint64_t)addend;
	}

	CHECK(h->starts_offset <= size - 4);
	const uint8_t *starts = b + h->starts_offset;
	uint64_t left = size - h->starts_offset;
	uint32_t nseg;
	memcpy(&nseg, starts, 4);
	CHECK(nseg <= (left - 4) / 4);
	for (uint32_t i = 0; i < nseg; i++) {
		uint32_t so;
		uint16_t pgsz, fmt, npage, start;
		memcpy(&so, starts + 4 + 4 * i, 4);
		if (!so)
			continue;
		CHECK(so < left && left - so >= CHAINED_SEG_FIXED);
		memcpy(&pgsz, starts + so + 4, 2);
		memcpy(&fmt, starts + so + 6, 2);
		memcpy(&npage, starts + so + 20, 2);
		CHECK((left - so - CHAINED_SEG_FIXED) / 2 >= npage);
		if (fmt != CHAINED_PTR_64 && fmt != CHAINED_PTR_64_OFFSET)
			die("%s: unsupported chained pointer format %u", img->path, fmt);
		for (unsigned pg = 0; pg < npage; pg++) {
			memcpy(&start, starts + so + CHAINED_SEG_FIXED + 2 * pg, 2);
			if (start != CHAINED_START_NONE)
				chain_page(img, seg_index(img, i, pz),
				    (uint64_t)pg * pgsz + start, fmt, binds, h->imports_count);
		}
	}
	free(binds);
#undef CHECK
}

static bool has_pagezero(const struct image *img)
{
	const struct mach_header_64 *mh = (const void *)img->file;
	const struct segment_command_64 *s = (const void *)(mh + 1);
	return mh->ncmds && s->cmd == LC_SEGMENT_64 && s->vmaddr == 0 && s->vmsize &&
	    s->filesize == 0 && s->initprot == 0;
}

/*
 * How things were bound before LC_DYLD_INFO, and by older versions of Go's
 * linker: each entry of a pointer section has an entry in the "indirect"
 * table that names its symbol. The library's number is in the symbol.
 */
static void do_indirect(struct image *img)
{
	const struct mach_header_64 *mh = (const void *)img->file;
	const struct load_command *lc = (const void *)(mh + 1);
	const struct nlist_64 *syms = img->syms;

	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
		if (lc->cmd != LC_SEGMENT_64)
			continue;
		const struct segment_command_64 *g = (const void *)lc;
		const struct section_64 *s = (const void *)(g + 1);
		for (uint32_t k = 0; k < g->nsects; k++, s++) {
			uint32_t type = s->flags & SECTION_TYPE;
			if (type != S_NON_LAZY_SYMBOL_POINTERS && type != S_LAZY_SYMBOL_POINTERS)
				continue;
			uint64_t n = s->size / 8;
			if (!image_has(img, s->addr, s->size) || s->reserved1 > img->nindirect ||
			    n > img->nindirect - s->reserved1)
				die("%s: malformed symbol pointers", img->path);
			uint64_t *at = image_addr(img, s->addr);
			for (uint64_t j = 0; j < n; j++) {
				uint32_t x = img->indirect[s->reserved1 + j];
				if (x & 0xc0000000)	/* local: already an address */
					continue;
				if (x >= img->nsyms || syms[x].strx >= img->strsize ||
				    !memchr(img->strs + syms[x].strx, 0, img->strsize - syms[x].strx))
					die("%s: malformed symbol pointers", img->path);
				if ((syms[x].type & N_TYPE) == N_SECT) {
					at[j] = syms[x].value;
					continue;
				}
				int64_t lib = img->mhflags & MH_TWOLEVEL ? syms[x].desc >> 8 : 0xfe;
				at[j] = resolve(img, lib == 0xfe ? -2 : lib == 0xff ? -1 : lib,
				    img->strs + syms[x].strx, syms[x].desc & N_WEAK_REF);
			}
		}
	}
}

void image_fixup(struct image *img)
{
	bool pz = has_pagezero(img);

	if (img->chained) {
		do_chained(img, pz);
	} else if (img->info) {
		const struct dyld_info_command *d = (const void *)img->info;
		do_rebase(img, stream(img, d->rebase_off, d->rebase_size), pz);
		do_bind(img, stream(img, d->bind_off, d->bind_size), pz, false, false);
		do_bind(img, stream(img, d->lazy_bind_off, d->lazy_bind_size), pz, true, false);
		do_bind(img, stream(img, d->weak_bind_off, d->weak_bind_size), pz, false, true);
	} else if (!img->relocs && !img->slide)
		do_indirect(img);
	else
		die("%s: uses pre-10.6 relocations; not supported", img->path);
}
