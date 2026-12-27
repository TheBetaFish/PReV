/* Signal numbers, siginfo, masks, setjmp, wait statuses, and exec of ourselves. */
#include "check.h"
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile sig_atomic_t got, got_pid;
static sigjmp_buf env;
static void *bad;
static void h(int s) { got = s; }
static void hi(int s, siginfo_t *i, void *u) { (void)u; got = s; got_pid = i->si_pid; }
static void segv(int s, siginfo_t *i, void *u) { (void)s; (void)u; bad = i->si_addr; siglongjmp(env, 5); }
static int depth(jmp_buf j, int n) { if (n) return depth(j, n - 1) + 1; longjmp(j, 0); }
int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "child")) {
		CHECK(!strcmp(argv[0], "renamed") && !strcmp(argv[2], "a b"));
		return 33;
	}
	CHECK(SIGUSR1 == 30 && signal(SIGUSR1, h) == SIG_DFL && !raise(SIGUSR1) && got == SIGUSR1);
	CHECK(signal(SIGUSR1, SIG_IGN) == h && signal(SIGUSR1, SIG_DFL) == SIG_IGN);

	struct sigaction a = { .sa_flags = SA_SIGINFO }, o;
	a.sa_sigaction = hi;
	sigemptyset(&a.sa_mask);
	sigaddset(&a.sa_mask, SIGUSR2);
	CHECK(!sigaction(SIGCHLD, &a, NULL) && !sigaction(SIGCHLD, NULL, &o));
	CHECK(o.sa_sigaction == hi && (o.sa_flags & SA_SIGINFO) && o.sa_mask == a.sa_mask);
	CHECK(!kill(getpid(), SIGCHLD) && got == SIGCHLD && got_pid == getpid());
	signal(SIGCHLD, SIG_DFL);

	sigset_t s, old;
	sigemptyset(&s);
	sigaddset(&s, SIGUSR1);
	signal(SIGUSR1, h);
	got = 0;
	CHECK(!sigprocmask(SIG_BLOCK, &s, &old) && !raise(SIGUSR1) && !got);
	CHECK(!sigpending(&s) && sigismember(&s, SIGUSR1));
	CHECK(!sigprocmask(SIG_SETMASK, &old, NULL) && got == SIGUSR1);

	/* Twice: the second fault is only caught if siglongjmp restored the mask. */
	a.sa_sigaction = segv;
	CHECK(!sigaction(SIGSEGV, &a, NULL));
	for (int i = 0; i < 2; i++) {
		bad = NULL;
		int r = sigsetjmp(env, 1);
		if (!r)
			*(volatile int *)0x1230 = 1;
		CHECK(r == 5 && bad == (void *)0x1230);
	}
	struct { jmp_buf j; char guard[64]; } g;
	memset(g.guard, 0x5a, 64);
	if (setjmp(g.j) == 0)
		depth(g.j, 10);
	for (int i = 0; i < 64; i++)
		CHECK(g.guard[i] == 0x5a);

	int st;
	pid_t p = fork();
	if (!p) {
		signal(SIGUSR1, SIG_DFL);
		raise(SIGUSR1);
		_exit(0);
	}
	CHECK(waitpid(p, &st, 0) == p && WIFSIGNALED(st) && WTERMSIG(st) == SIGUSR1);
	if (!(p = fork())) {
		execl(argv[0], "renamed", "child", "a b", (char *)NULL);
		_exit(99);
	}
	CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 33);
	if (!(p = fork())) {
		execlp("sh", "sh", "-c", "exit 12", (char *)NULL);
		_exit(99);
	}
	CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 12);
	CHECK(waitpid(-1, &st, 0) == -1 && errno == ECHILD);
	puts("ok");
	return 0;
}
