/* struct stat, dirent, open flags, fcntl, and errno values. */
#include "check.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
int main(void)
{
	char dir[] = "/tmp/prevXXXXXX", p[64], q[64], b[1024];
	struct stat st, l;
	CHECK(mkdtemp(dir));
	snprintf(p, sizeof p, "%s/file", dir);
	snprintf(q, sizeof q, "%s/link", dir);
	int fd = open(p, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0640);
	CHECK(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC));
	CHECK(open(p, O_CREAT | O_EXCL | O_RDWR, 0640) == -1 && errno == EEXIST);
	CHECK(write(fd, "0123456789", 10) == 10);
	CHECK(fstat(fd, &st) == 0 && st.st_size == 10 && S_ISREG(st.st_mode));
	CHECK((st.st_mode & 0777) == 0640 && st.st_nlink == 1 && st.st_uid == getuid());
	CHECK(st.st_blksize >= 512 && time(NULL) - st.st_mtimespec.tv_sec < 60);
	struct timeval tv[2] = { { 1000, 0 }, { 2000, 500000 } };
	CHECK(!utimes(p, tv) && !stat(p, &st));
	CHECK(st.st_mtimespec.tv_sec == 2000 && st.st_mtimespec.tv_nsec == 500000000);
	CHECK(symlink("file", q) == 0 && lstat(q, &l) == 0 && S_ISLNK(l.st_mode));
	CHECK(stat(q, &l) == 0 && l.st_ino == st.st_ino);
	CHECK(open(q, O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP);
	CHECK(open(p, O_RDONLY | O_DIRECTORY) == -1 && errno == ENOTDIR);
	CHECK(fcntl(fd, F_GETPATH, b) == 0 && strstr(b, "/file"));

	int fl = fcntl(fd, F_GETFL);
	CHECK((fl & O_ACCMODE) == O_RDWR && !(fl & O_APPEND));
	CHECK(fcntl(fd, F_SETFL, O_APPEND) == 0 && (fcntl(fd, F_GETFL) & O_APPEND));
	struct flock lk = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
	CHECK(fcntl(fd, F_SETLK, &lk) == 0);
	lk.l_type = F_WRLCK;
	CHECK(fcntl(fd, F_GETLK, &lk) == 0 && lk.l_type == F_UNLCK);

	char *m = mmap(NULL, 10, PROT_READ, MAP_PRIVATE, fd, 0);
	CHECK(m != MAP_FAILED && !memcmp(m, "0123456789", 10));
	m = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	CHECK(m != MAP_FAILED && m[12345] == 0);
	m[12345] = 1;

	/* An entry must survive reading another directory. */
	DIR *d = opendir(dir), *root;
	struct dirent *e;
	int files = 0, links = 0;
	CHECK(d);
	while ((e = readdir(d))) {
		char keep[64];
		strlcpy(keep, e->d_name, sizeof keep);
		CHECK((root = opendir("/")) && readdir(root) && !closedir(root));
		CHECK(!strcmp(keep, e->d_name) && e->d_namlen == strlen(e->d_name));
		files += e->d_type == DT_REG && !strcmp(e->d_name, "file") && e->d_ino == st.st_ino;
		links += e->d_type == DT_LNK && !strcmp(e->d_name, "link");
	}
	CHECK(files == 1 && links == 1 && !closedir(d));

	CHECK(rmdir(dir) == -1 && errno == ENOTEMPTY && ENOTEMPTY == 66);
	CHECK(unlink(q) == 0 && unlink(p) == 0 && rmdir(dir) == 0);
	CHECK(stat(p, &st) == -1 && errno == ENOENT);

	int pfd[2];
	CHECK(pipe(pfd) == 0 && fcntl(pfd[0], F_SETFL, O_NONBLOCK) == 0);
	CHECK(read(pfd[0], b, 1) == -1 && errno == EAGAIN && EAGAIN == 35);
	errno = 0;
	CHECK(strtol("99999999999999999999", NULL, 10) == __LONG_MAX__ && errno == ERANGE);
	errno = ENOTEMPTY;
	CHECK(errno == ENOTEMPTY && !strcmp(strerror(ENOTEMPTY), "Directory not empty"));
	puts("ok");
	return 0;
}
