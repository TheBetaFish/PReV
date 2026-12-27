/* The framework functions PReV provides, found with dlsym: Zig has no headers for them. */
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include "check.h"

#define GET(ret, name, ...) ret (*name)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))dlsym(RTLD_DEFAULT, #name); CHECK(name)
#define UTF8 0x08000100

int main(void)
{
	GET(void *, CFStringCreateWithBytes, void *, const char *, long, uint32_t, unsigned char);
	GET(long, CFStringGetLength, void *);
	GET(long, CFStringGetBytes, void *, long, long, uint32_t, unsigned char, unsigned char, char *, long, long *);
	GET(void *, CFDictionaryCreate, void *, void **, void **, long, void *, void *);
	GET(unsigned char, CFDictionaryGetValueIfPresent, void *, void *, void **);
	GET(void *, CFArrayCreate, void *, void **, long, void *);
	GET(unsigned char, CFEqual, void *, void *);
	GET(void *, CFNumberCreate, void *, long, void *);
	GET(unsigned char, CFNumberGetValue, void *, long, void *);
	GET(void, CFRelease, void *);
	GET(int32_t, SecTrustCreateWithCertificates, void *, void *, void **);
	GET(unsigned char, SecTrustEvaluateWithError, void *, void **);
	GET(long, CFErrorGetCode, void *);
	void *cb = dlsym(RTLD_DEFAULT, "kCFTypeDictionaryKeyCallBacks");
	CHECK(cb);

	/* e-acute and an emoji: 2 and 4 bytes, but 1 and 2 of CFString's units. */
	void *s = CFStringCreateWithBytes(NULL, "a\xc3\xa9\xf0\x9f\x98\x80z", 8, UTF8, 0);
	char b[16];
	long used;
	CHECK(s && CFStringGetLength(s) == 5);
	CHECK(CFStringGetBytes(s, 1, 3, UTF8, 0, 0, b, sizeof b, &used) == 3 && used == 6);
	CHECK(!memcmp(b, "\xc3\xa9\xf0\x9f\x98\x80", 6));
	CHECK(CFStringGetBytes(s, 0, 5, UTF8, 0, 0, b, 4, &used) == 2 && used == 3);
	CHECK(!CFStringCreateWithBytes(NULL, "\xc3", 1, UTF8, 0));

	int64_t n = 300;
	int8_t small;
	double d;
	void *num = CFNumberCreate(NULL, 4, &n);
	CHECK(CFNumberGetValue(num, 13, &d) && d == 300 && !CFNumberGetValue(num, 1, &small));

	/* The containers hold their own references, and compare keys by value. */
	void *dict = CFDictionaryCreate(NULL, &s, &num, 1, cb, cb), *v = NULL;
	void *arr = CFArrayCreate(NULL, &s, 1, cb);
	void *same = CFStringCreateWithBytes(NULL, "a\xc3\xa9\xf0\x9f\x98\x80z", 8, UTF8, 0);
	void *arr2 = CFArrayCreate(NULL, &same, 1, cb);
	CFRelease(s);
	CFRelease(num);
	CHECK(CFDictionaryGetValueIfPresent(dict, same, &v) && CFNumberGetValue(v, 4, &n) && n == 300);
	CHECK(!CFDictionaryGetValueIfPresent(dict, v, NULL) && CFEqual(arr, arr2));
	CFRelease(dict);
	CFRelease(arr);
	CFRelease(arr2);
	CFRelease(same);

	/* Nothing here can check a certificate, so nothing may be called trusted. */
	void *trust, *err = NULL;
	close(2);
	open("/dev/null", O_WRONLY);
	CHECK(!SecTrustCreateWithCertificates(NULL, NULL, &trust));
	CHECK(!SecTrustEvaluateWithError(trust, &err) && err && CFErrorGetCode(err));

	/* Every Mac has this file. */
	char plist[2048] = { 0 };
	int fd = open("/System/Library/CoreServices/SystemVersion.plist", O_RDONLY);
	CHECK(fd >= 0 && read(fd, plist, sizeof plist - 1) > 0 && strstr(plist, "ProductVersion"));
	puts("ok");
	return 0;
}
