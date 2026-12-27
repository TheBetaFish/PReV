/*
 * Mach-O thread-local variables. Each variable has a {thunk, key, offset}
 * descriptor; code calls thunk(descriptor) and gets the address back.
 */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "macho.h"
#include "prev.h"

struct tlv_desc { void *thunk; uint64_t key, offset; };

void prev_tlv_thunk(void);	/* asm.S: preserves everything but rax */

void *prev_tlv_address(struct tlv_desc *d);
void *prev_tlv_address(struct tlv_desc *d)
{
	struct image *img = (struct image *)(uintptr_t)d->key;
	pthread_key_t k = *(pthread_key_t *)img->tls_key;
	char *base = pthread_getspecific(k);

	if (!base) {
		size_t n = (img->tls_memsz + 63) & ~(size_t)63;
		if (posix_memalign((void **)&base, 64, n ? n : 64))
			die("out of memory for thread-local storage");
		memset(base, 0, n);
		memcpy(base, img->tls_init, img->tls_filesz);
		pthread_setspecific(k, base);
	}
	return base + d->offset;
}

void tlv_setup(struct image *img)
{
	const struct mach_header_64 *mh = (const void *)img->file;
	const uint8_t *p = (const uint8_t *)(mh + 1);
	uint64_t lo = UINT64_MAX, hi = 0, fhi = 0;

	/* Load commands were validated when the image was opened. */
	for (int pass = 0; pass < 2; pass++) {
		const uint8_t *q = p;
		for (uint32_t i = 0; i < mh->ncmds; i++) {
			const struct load_command *lc = (const void *)q;
			q += lc->cmdsize;
			if (lc->cmd != LC_SEGMENT_64)
				continue;
			const struct segment_command_64 *g = (const void *)lc;
			const struct section_64 *s = (const void *)(g + 1);
			for (uint32_t j = 0; j < g->nsects; j++, s++) {
				uint32_t t = s->flags & SECTION_TYPE;
				if (t < S_THREAD_LOCAL_REGULAR || t > S_THREAD_LOCAL_VARIABLES)
					continue;
				if (!image_has(img, s->addr, s->size))
					die("%s: malformed thread-local section", img->path);
				if (pass == 0 && t != S_THREAD_LOCAL_VARIABLES) {
					if (s->addr < lo)
						lo = s->addr;
					if (s->addr + s->size > hi)
						hi = s->addr + s->size;
					if (t == S_THREAD_LOCAL_REGULAR && s->addr + s->size > fhi)
						fhi = s->addr + s->size;
				} else if (pass == 1 && t == S_THREAD_LOCAL_VARIABLES) {
					struct tlv_desc *d = image_addr(img, s->addr);
					for (uint64_t k = 0; k < s->size / sizeof *d; k++) {
						d[k].thunk = (void *)prev_tlv_thunk;
						d[k].key = (uint64_t)(uintptr_t)img;
					}
				}
			}
		}
		if (pass == 0) {
			if (hi == 0)
				return;
			if (!image_has(img, lo, hi - lo))
				die("%s: malformed thread-local sections", img->path);
			img->tls_memsz = hi - lo;
			img->tls_filesz = fhi > lo ? fhi - lo : 0;
			img->tls_init = image_addr(img, lo);
			pthread_key_t *k = xcalloc(1, sizeof *k);
			if (pthread_key_create(k, free))
				die("pthread_key_create failed");
			img->tls_key = k;
		}
	}
}
