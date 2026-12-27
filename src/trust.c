/*
 * Deciding whether a certificate chain is genuine, for programs that ask macOS
 * to do it. The checking itself is the host's OpenSSL, loaded when first
 * needed; without it every certificate is refused.
 */
#include <arpa/inet.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "darwin.h"
#include "prev.h"

/* ---- the host's trusted roots, a PEM file ---- */

static struct der *roots;
static size_t nroots;

static void read_roots(void)
{
	static const char *const paths[] = { "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem",
	    "/etc/pki/tls/certs/ca-bundle.crt", "/usr/local/etc/ssl/cert.pem" };
	static const char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	enum { MAX = 65536 };
	uint8_t *b = xcalloc(1, MAX);
	size_t cap = 0, used = 0;
	uint32_t bits = 0;
	int have = 0;
	bool inside = false;
	char line[256];
	FILE *f = NULL;

	for (size_t i = 0; !f && i < sizeof paths / sizeof paths[0]; i++)
		f = fopen(paths[i], "re");
	while (f && fgets(line, sizeof line, f)) {
		if (!strncmp(line, "-----BEGIN CERTIFICATE", 22)) {
			inside = true;
			used = bits = 0;
			have = 0;
		} else if (!strncmp(line, "-----END", 8)) {
			if (inside && used) {
				if (nroots == cap) {
					cap = cap ? cap * 2 : 256;
					struct der *bigger = realloc(roots, cap * sizeof *roots);
					if (!bigger)
						die("out of memory");
					roots = bigger;
				}
				uint8_t *copy = xcalloc(1, used);
				memcpy(copy, b, used);
				roots[nroots++] = (struct der){ copy, (long)used };
			}
			inside = false;
		} else if (inside) {
			for (char *p = line; *p; p++) {
				const char *q = strchr(abc, *p);
				if (!q)
					continue;
				bits = bits << 6 | (uint32_t)(q - abc);
				if ((have += 6) >= 8) {
					have -= 8;
					if (used < MAX)
						b[used++] = (uint8_t)(bits >> have);
				}
			}
		}
	}
	if (f)
		fclose(f);
	free(b);
	if (!nroots)
		dbg("no list of trusted certificates found");
}
const struct der *trust_roots(size_t *n)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	pthread_once(&once, read_roots);
	*n = nroots;
	return roots;
}

/* ---- OpenSSL, 1.1 or later, without needing its headers ---- */

#define FUNCS(X) \
	X(void *, d2i_X509, void **, const unsigned char **, long) \
	X(int, i2d_X509, void *, unsigned char **) \
	X(void, X509_free, void *) \
	X(void *, X509_STORE_new, void) \
	X(void, X509_STORE_free, void *) \
	X(int, X509_STORE_add_cert, void *, void *) \
	X(void *, X509_STORE_CTX_new, void) \
	X(void, X509_STORE_CTX_free, void *) \
	X(int, X509_STORE_CTX_init, void *, void *, void *, void *) \
	X(int, X509_STORE_CTX_set_default, void *, const char *) \
	X(void *, X509_STORE_CTX_get0_param, void *) \
	X(int, X509_STORE_CTX_get_error, void *) \
	X(void *, X509_STORE_CTX_get0_chain, void *) \
	X(const char *, X509_verify_cert_error_string, long) \
	X(int, X509_verify_cert, void *) \
	X(int, X509_VERIFY_PARAM_set_flags, void *, unsigned long) \
	X(void, X509_VERIFY_PARAM_set_time, void *, time_t) \
	X(void, X509_VERIFY_PARAM_set_auth_level, void *, int) \
	X(int, X509_VERIFY_PARAM_set1_host, void *, const char *, size_t) \
	X(int, X509_VERIFY_PARAM_set1_ip_asc, void *, const char *) \
	X(void, X509_VERIFY_PARAM_set_hostflags, void *, unsigned) \
	X(void *, OPENSSL_sk_new_null, void) \
	X(int, OPENSSL_sk_push, void *, const void *) \
	X(int, OPENSSL_sk_num, const void *) \
	X(void *, OPENSSL_sk_value, const void *, int) \
	X(void, OPENSSL_sk_free, void *) \
	X(void, ERR_clear_error, void)
#define X(ret, name, ...) static ret (*p_##name)(__VA_ARGS__);
FUNCS(X)
#undef X

static bool ready;
static void *system_store;	/* holds the host's roots, parsed once */

static void *new_store(const struct der *d, size_t n)
{
	void *s = p_X509_STORE_new();
	for (size_t i = 0; s && i < n; i++) {
		const unsigned char *p = d[i].p;
		void *x = p_d2i_X509(NULL, &p, d[i].n);
		if (x) {
			p_X509_STORE_add_cert(s, x);	/* takes its own reference */
			p_X509_free(x);
		}
	}
	return s;
}

static void load(void)
{
	static const char *const names[] = { "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so.4",
	    "libcrypto.so.35", "libcrypto.so.30", "libcrypto.so.111", "libcrypto.so" };
	void *h = NULL;
	size_t n;

	for (size_t i = 0; !h && i < sizeof names / sizeof names[0]; i++)
		h = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
	if (!h)
		return;
#define X(ret, name, ...) \
	if (!(p_##name = (ret (*)(__VA_ARGS__))dlsym(h, #name))) { \
		dbg("the host's libcrypto has no " #name); \
		return; \
	}
	FUNCS(X)
#undef X
	const struct der *r = trust_roots(&n);
	system_store = new_store(r, n);
	ready = system_store != NULL;
}

/* Results, as OSStatus values. */
#define NOT_TRUSTED	(-67843)
#define EXPIRED		(-67818)
#define NOT_YET_VALID	(-67819)
#define WRONG_HOST	(-67602)

int trust_check(const struct trust_query *q, struct der **chain, size_t *nchain, char err[160])
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	void *store = NULL, *own = NULL, *ctx = NULL, *others = NULL, *leaf = NULL, *param;
	const unsigned char *p;
	unsigned char ip[16];
	int result = NOT_TRUSTED;
	char host[512];

	*chain = NULL;
	*nchain = 0;
	pthread_once(&once, load);
	if (!ready) {
		snprintf(err, 160, "PReV needs OpenSSL's libcrypto to check certificates, and "
		    "this system doesn't have a usable one");
		return NOT_TRUSTED;
	}
	snprintf(err, 160, "certificate is not trusted");
	if (!q->ncerts)
		return NOT_TRUSTED;
	if (q->nanchors || q->anchors_only) {
		size_t nr = 0;
		const struct der *r = q->anchors_only ? NULL : trust_roots(&nr);
		struct der *all = xcalloc(q->nanchors + nr + 1, sizeof *all);
		if (q->nanchors)
			memcpy(all, q->anchors, q->nanchors * sizeof *all);
		if (nr)
			memcpy(all + q->nanchors, r, nr * sizeof *all);
		store = own = new_store(all, q->nanchors + nr);
		free(all);
	} else
		store = system_store;

	p = q->certs[0].p;
	leaf = p_d2i_X509(NULL, &p, q->certs[0].n);
	others = p_OPENSSL_sk_new_null();
	ctx = p_X509_STORE_CTX_new();
	if (!store || !leaf || !others || !ctx)
		goto out;
	for (size_t i = 1; i < q->ncerts; i++) {
		p = q->certs[i].p;
		void *x = p_d2i_X509(NULL, &p, q->certs[i].n);
		if (x && !p_OPENSSL_sk_push(others, x))
			p_X509_free(x);
	}
	if (p_X509_STORE_CTX_init(ctx, store, leaf, others) != 1)
		goto out;
	if (q->usage && p_X509_STORE_CTX_set_default(ctx, q->usage) != 1)
		goto out;
	param = p_X509_STORE_CTX_get0_param(ctx);
	/* Like macOS: anchors needn't be self-signed; no SHA-1 or short keys. */
	p_X509_VERIFY_PARAM_set_flags(param, 0x80000);		/* PARTIAL_CHAIN */
	p_X509_VERIFY_PARAM_set_auth_level(param, 2);
	if (q->has_time)
		p_X509_VERIFY_PARAM_set_time(param, (time_t)q->time);
	if (q->host) {
		size_t n = strlen(q->host);
		if (n >= sizeof host)
			goto out;
		memcpy(host, q->host, n + 1);
		if (n > 2 && host[0] == '[' && host[n - 1] == ']') {
			memmove(host, host + 1, n - 2);
			host[n -= 2] = 0;
		} else if (n > 1 && host[n - 1] == '.')
			host[--n] = 0;
		if (!n) {		/* OpenSSL would take this as "don't check" */
			snprintf(err, 160, "no host name to check the certificate against");
			result = WRONG_HOST;
			goto out;
		}
		/* Only alternative names count, never the subject; no partial wildcards. */
		p_X509_VERIFY_PARAM_set_hostflags(param, 0x20 | 0x4);
		if ((inet_pton(AF_INET, host, ip) == 1 || inet_pton(AF_INET6, host, ip) == 1 ?
		    p_X509_VERIFY_PARAM_set1_ip_asc(param, host) :
		    p_X509_VERIFY_PARAM_set1_host(param, host, n)) != 1)
			goto out;
	}
	int ok = p_X509_verify_cert(ctx), e = p_X509_STORE_CTX_get_error(ctx);
	if (ok != 1 || e != 0) {
		snprintf(err, 160, "%s", p_X509_verify_cert_error_string(e));
		result = e == 10 ? EXPIRED : e == 9 ? NOT_YET_VALID :
		    e == 62 || e == 64 ? WRONG_HOST : NOT_TRUSTED;
		goto out;
	}
	void *c = p_X509_STORE_CTX_get0_chain(ctx);
	int n = c ? p_OPENSSL_sk_num(c) : 0;
	if (n < 1)
		goto out;
	*chain = xcalloc((size_t)n, sizeof **chain);
	for (int i = 0; i < n; i++) {
		void *x = p_OPENSSL_sk_value(c, i);
		int len = p_i2d_X509(x, NULL);
		if (len <= 0)
			goto out;
		unsigned char *b = xcalloc(1, (size_t)len), *w = b;
		p_i2d_X509(x, &w);
		(*chain)[(*nchain)++] = (struct der){ b, len };
	}
	result = 0;
out:
	if (ctx)
		p_X509_STORE_CTX_free(ctx);
	for (int i = 0; others && i < p_OPENSSL_sk_num(others); i++)
		p_X509_free(p_OPENSSL_sk_value(others, i));
	if (others)
		p_OPENSSL_sk_free(others);
	if (leaf)
		p_X509_free(leaf);
	if (own)
		p_X509_STORE_free(own);
	p_ERR_clear_error();
	return result;
}
void trust_chain_free(struct der *chain, size_t n)
{
	for (size_t i = 0; i < n; i++)
		free((void *)chain[i].p);
	free(chain);
}
