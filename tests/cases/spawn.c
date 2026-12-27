/* posix_spawn, dlsym, dyld queries, dispatch semaphores, sigaltstack, _r lookups. */
#include "check.h"
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
int exported(void) { return 77; }
static dispatch_semaphore_t sem;
static char *lo, *hi;
static volatile int on_alt;
static void h(int s) { char c; (void)s; on_alt = &c >= lo && &c < hi; }
static void *poster(void *a) { usleep(5000); dispatch_semaphore_signal(sem); return a; }
int main(int argc, char **argv)
{
	if (argc == 2) {
		write(1, argv[1], strlen(argv[1]));
		return 21;
	}
	int fd[2], st;
	char b[16] = "";
	pid_t p;
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t at;
	char *av[] = { "child", "piped", NULL }, *sh[] = { "sh", "-c", "exit 4", NULL };
	CHECK(!pipe(fd) && !posix_spawn_file_actions_init(&fa) && !posix_spawnattr_init(&at));
	CHECK(!posix_spawn_file_actions_adddup2(&fa, fd[1], 1));
	CHECK(!posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP) && !posix_spawnattr_setpgroup(&at, 0));
	CHECK(!posix_spawn(&p, argv[0], &fa, &at, av, environ));
	CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 21);
	CHECK(read(fd[0], b, sizeof b) == 5 && !strcmp(b, "piped"));
	CHECK(!posix_spawn_file_actions_destroy(&fa) && !posix_spawnattr_destroy(&at));
	CHECK(!posix_spawnp(&p, "sh", NULL, NULL, sh, environ));
	CHECK(waitpid(p, &st, 0) == p && WEXITSTATUS(st) == 4);
	CHECK(posix_spawnp(&p, "no-such-program", NULL, NULL, sh, environ) == ENOENT);

	int (*fn)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "exported");
	CHECK(fn && fn() == 77 && dlsym(RTLD_DEFAULT, "getpid"));
	CHECK(!dlsym(RTLD_DEFAULT, "nope") && strstr(dlerror(), "nope") && !dlerror());
	CHECK(_dyld_image_count() >= 1 && _dyld_get_image_header(0)->magic == MH_MAGIC_64);

	CHECK((sem = dispatch_semaphore_create(1)));
	CHECK(!dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW) && dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW));
	CHECK(dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3000000)));
	pthread_t t;
	CHECK(!pthread_create(&t, NULL, poster, NULL));
	CHECK(!dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER) && !pthread_join(t, NULL));

	stack_t ss = { .ss_size = 65536 }, os;
	lo = ss.ss_sp = malloc(65536);
	hi = lo + 65536;
	struct sigaction a = { .sa_flags = SA_ONSTACK };
	a.sa_handler = h;
	CHECK(!sigaltstack(&ss, NULL) && !sigaltstack(NULL, &os) && os.ss_sp == lo && os.ss_size == 65536);
	CHECK(!sigaction(SIGUSR2, &a, NULL) && !raise(SIGUSR2) && on_alt);

	struct passwd pw, *r;
	char buf[2048];
	CHECK(!getpwuid_r(getuid(), &pw, buf, sizeof buf, &r) && r == &pw && pw.pw_uid == getuid() && pw.pw_dir[0] == '/');
	puts("ok");
	return 0;
}
