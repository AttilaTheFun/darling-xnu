// fmount() of a null view, and taking it away (null_view.c, fmount.c), against the real kernel: what is made, and every
// refusal. Built with the host's headers. Needs root, and mounts of its own: it unshares them. usage: null-view [seconds of races]
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "check.h"

long sys_fmount(const char* type, int fd, int flags, const void* data);
long null_view_unmount(const char* on, int force, unsigned int user);

// ---- stand-ins for what lies outside
static unsigned int user = 501;
long sys_geteuid(void) { return user; }
long close_internal(int fd) { return close(fd); }
int fdpath(int fd, char* out, size_t size)
{
	char name[64];
	sprintf(name, "/proc/self/fd/%d", fd);
	ssize_t n = readlink(name, out, size - 1);
	if (n < 0)
		return -errno;
	out[n] = 0;
	return 0;
}
int __simple_sprintf(char* out, const char* format, ...)
{
	va_list list;
	va_start(list, format);
	int n = vsprintf(out, format, list);
	va_end(list);
	return n;
}
unsigned long long __simple_atoi(const char* text, const char** end) { return strtoull(text, (char**) end, 10); }

// ---- macOS' numbers for the errors
enum { M_EPERM = 1, M_EACCES = 13, M_EFAULT = 14, M_EBUSY = 16, M_ENODEV = 19, M_ENOTDIR = 20, M_EINVAL = 22, M_ENOSPC = 28, M_ENOTSUP = 45,
	M_ELOOP = 62, M_ENAMETOOLONG = 63, M_ENOTEMPTY = 66 };
enum { MNT_RDONLY_ = 1, MNT_UPDATE_ = 0x10000, MNT_UNION_ = 0x20 };

static char top[] = "/tmp/null-view.XXXXXX";
static char views[256], app[256];

static void make(const char* path, mode_t mode, uid_t owner)
{
	mkdir(path, 0755);
	chown(path, owner, 20);
	chmod(path, mode);
}

static char* new_target(char* path, int i)
{
	sprintf(path, "%s/%08X-0000-4000-8000-00000000BEEF", views, i);
	make(path, 0555, 501);
	return path;
}

// what lsd does, with the file user of the macOS user; the answer as macOS numbers it (0 or -errno)
static long view(const char* from, const char* on)
{
	struct { unsigned long long flags; char path[2000]; } data = { 0 };
	strcpy(data.path, from);
	int fd = open(on, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -1000 - errno;
	setfsuid(user >= 501 ? user : 0);
	long ret = sys_fmount("nullfs", fd, MNT_RDONLY_, &data);
	setfsuid(0);
	close(fd);
	return ret;
}

static int mounts_on(const char* path) // mounts on it or below
{
	char line[8192], id[4][4096];
	int n = 0;
	FILE* f = fopen("/proc/self/mountinfo", "r");
	char name[1024];
	strcpy(name, strcmp(path, "/") == 0 ? "" : path);
	for (char* p = name; *p; p++)
		if (*p == ' ')
			*p = '?';
	while (fgets(line, sizeof(line), f))
	{
		for (char* space; (space = strstr(line, "\\040")); memmove(space + 1, space + 4, strlen(space + 4) + 1))
			*space = '?'; // (one word for sscanf)
		if (sscanf(line, "%4095s %4095s %*s %4095s %4095s", id[0], id[1], id[2], id[3]) == 4 && strncmp(id[3], name, strlen(name)) == 0
			&& (id[3][strlen(name)] == 0 || id[3][strlen(name)] == '/'))
			n++;
	}
	fclose(f);
	return n;
}

static void refused(const char* what, const char* from, const char* on, long error)
{
	int before = mounts_on("/");
	long ret = view(from, on);
	CHECK(ret == -error && mounts_on("/") == before, "refused: %s (%ld, wanted %ld), nothing left", what, ret, -error);
}

static volatile int stop;
static char swapped[300], elsewhere[300], aside[300];
static void* swap(void* unused) // AppTranslocation is the folder, then a link to another place, and so on
{
	while (!stop)
	{
		rename(swapped, aside);
		symlink(elsewhere, swapped);
		unlink(swapped);
		rename(aside, swapped);
	}
	return unused;
}

int main(int argc, char** argv)
{
	char a[1024], b[1024], c[1024];
	struct stat st;
	int seconds = argc > 1 ? atoi(argv[1]) : 5;

	if (geteuid() != 0 || unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL))
	{
		printf("SKIP: it needs root, and mounts of its own\n");
		return 0;
	}
	mkdtemp(top);
	chmod(top, 0755);
	sprintf(a, "%s/T", top);
	make(a, 0755, 501);
	sprintf(views, "%s/T/AppTranslocation", top);
	make(views, 0755, 501);
	sprintf(app, "%s/An App.app", top);
	make(app, 0755, 501);
	sprintf(a, "%s/file", app);
	close(creat(a, 0644));
	sprintf(a, "%s/below", app);
	make(a, 0755, 501);
	mount("tmpfs", a, "tmpfs", 0, NULL);
	strcat(a, "/other");
	close(creat(a, 0644));

	printf("-- a view\n");
	new_target(b, 1);
	long ret = view(app, b);
	CHECK(ret == 0, "it is made: %ld", ret);
	sprintf(a, "%s/d/An App.app/file", b);
	CHECK(stat(a, &st) == 0, "the app is in it");
	sprintf(a, "%s/d/An App.app/below/other", b);
	CHECK(stat(a, &st) != 0 && errno == ENOENT, "what is mounted below the app isn't");
	CHECK(mounts_on(b) == 2, "two mounts: %d", mounts_on(b));
	const char* places[] = { "x", "d/x", "d/An App.app/x" };
	for (int i = 0; i < 3; i++)
	{
		sprintf(a, "%s/%s", b, places[i]);
		int fd = open(a, O_CREAT | O_WRONLY, 0644);
		CHECK(fd < 0 && errno == EROFS, "root can't write %s in it: %s", places[i], strerror(errno));
	}
	stat(b, &st);
	CHECK(st.st_mode == 0040555 && st.st_uid == 501 && st.st_gid == 20, "its folder: %o, %d:%d", st.st_mode, st.st_uid, st.st_gid);
	{
		char line[8192];
		int good = 0;
		FILE* f = fopen("/proc/self/mountinfo", "r");
		while (fgets(line, sizeof(line), f))
			if (strstr(line, b) && strstr(line, " ro,nosuid,nodev"))
				good++;
		fclose(f);
		CHECK(good == 2, "both read-only, nosuid and nodev: %d", good);
	}

	printf("-- refusals\n");
	refused("a folder with a view on it", app, b, M_EBUSY);
	new_target(c, 2);
	chown(c, 502, 20);
	refused("another user's folder", app, c, M_EPERM);
	new_target(c, 3);
	sprintf(a, "%s/x", c);
	close(creat(a, 0644));
	refused("a folder that isn't empty", app, c, M_ENOTEMPTY);
	sprintf(c, "%s/T/AppTranslocation/not-a-uuid", top);
	make(c, 0700, 501);
	refused("a folder with another name", app, c, M_EPERM);
	sprintf(c, "%s/T/00000004-0000-4000-8000-00000000BEEF", top);
	make(c, 0700, 501);
	refused("a folder in another place", app, c, M_EPERM);
	new_target(c, 5);
	refused("an app that isn't there", "/nowhere/An App.app", c, 2);
	sprintf(a, "%s/Closed.app", top);
	make(a, 0700, 0);
	refused("an app that the user can't read", a, c, M_EACCES);
	make(a, 0744, 0);
	refused("an app that the user can't search", a, c, M_EACCES);
	sprintf(a, "%s/file", app);
	refused("a file instead of an app's folder", a, c, M_ENOTDIR);
	sprintf(a, "%s/Link.app", top);
	symlink(app, a);
	refused("a link to an app", a, c, M_ELOOP);
	sprintf(a, "%s/dir", top);
	symlink(top, a);
	strcat(a, "/An App.app");
	refused("an app behind a link", a, c, M_ELOOP);
	sprintf(a, "%s/../%s", app, "An App.app");
	refused("a path with .. in it", a, c, M_ELOOP);
	refused("a path that isn't whole", "An App.app", c, M_EINVAL);
	refused("the root", "/", c, M_EINVAL);
	sprintf(a, "%s/", top);
	memset(a + strlen(a), 'x', 240);
	make(a, 0755, 501);
	refused("a path too long to note", a, c, M_ENAMETOOLONG);
	user = 502;
	refused("the folder of the user who isn't asking", app, c, M_EPERM);
	user = 501;
	{
		struct { unsigned long long flags; char path[300]; } data = { 0 };
		int fd = open(c, O_RDONLY);
		strcpy(data.path, app);
		CHECK(sys_fmount("tmpfs", fd, 1, &data) == -M_ENODEV, "refused: another file system");
		CHECK(sys_fmount("nullfs", fd, 1 | MNT_UPDATE_, &data) == -M_ENOTSUP, "refused: an update");
		CHECK(sys_fmount("nullfs", fd, 1 | MNT_UNION_, &data) == -M_EPERM, "refused: a union");
		CHECK(sys_fmount("nullfs", fd, 1, NULL) == -M_EFAULT, "refused: no data");
		CHECK(sys_fmount("nullfs", -1, 1, &data) == -9, "refused: no descriptor");
		// opened, and then another folder has the name
		sprintf(a, "%s/was", views);
		rename(c, a);
		CHECK(sys_fmount("nullfs", fd, 1, &data) == -M_EPERM, "refused: a folder renamed since");
		rename(a, c);
		sprintf(a, "%s/real", top);
		rename(views, a);
		symlink(a, views);
		int through = open(c, O_RDONLY | O_DIRECTORY);
		CHECK(through >= 0 && sys_fmount("nullfs", through, 1, &data) == -M_EPERM, "refused: AppTranslocation is a link");
		unlink(views);
		rename(a, views);
		close(through);
		close(fd);
	}
	mount(NULL, "/", NULL, MS_SHARED, NULL);
	refused("a folder whose mounts others see too", app, c, M_EPERM);
	mount(NULL, "/", NULL, MS_PRIVATE, NULL);
	{
		int now = open("/proc/self/ns/mnt", O_RDONLY), first = open("/proc/1/ns/mnt", O_RDONLY);
		pid_t pid = fork();
		if (pid == 0)
		{
			// (in the first process' mounts: nothing may be made there, so it is tried on a folder that is there)
			setns(first, CLONE_NEWNS);
			long r = view(app, c);
			if (r == 0)
				umount2(c, MNT_DETACH);
			_exit(r == -M_EPERM ? 0 : 1);
		}
		int status;
		waitpid(pid, &status, 0);
		CHECK(status == 0, "refused: the mounts of the first process");
		close(now);
		close(first);
	}

	printf("-- taking it away\n");
	ret = null_view_unmount(b, 0, 502);
	CHECK(ret == -EPERM && mounts_on(b) == 2, "another user can't: %ld", ret);
	sprintf(a, "%s/d/An App.app/file", b);
	int busy = open(a, O_RDONLY);
	ret = null_view_unmount(b, 0, 501);
	CHECK(ret == -EBUSY && mounts_on(b) == 2, "not while it is in use: %ld", ret);
	ret = null_view_unmount(b, 1, 501);
	CHECK(ret == 0 && mounts_on(b) == 0, "but by force: %ld", ret);
	close(busy);
	CHECK(rmdir(b) == 0, "its folder can go");
	new_target(b, 1);
	CHECK(view(app, b) == 0 && null_view_unmount(b, 0, 501) == 0 && mounts_on(b) == 0, "its owner can");
	CHECK(view(app, b) == 0 && null_view_unmount(b, 0, 0) == 0 && mounts_on(b) == 0, "root can");
	CHECK(null_view_unmount(b, 0, 501) == 1, "nothing there: not for this call");
	mount("something", b, "tmpfs", 0, NULL);
	CHECK(null_view_unmount(b, 1, 501) == 1 && mounts_on(b) == 1, "another mount at such a place stays");
	umount(b);
	mount("nullfs:501:/somewhere", b, "tmpfs", 0, NULL);
	CHECK(null_view_unmount(b, 1, 501) == 1 && mounts_on(b) == 1, "one with a view's source, but written to, stays");
	umount(b);
	sprintf(a, "%s/below", app);
	CHECK(null_view_unmount(a, 1, 501) == 1 && mounts_on(a) == 1, "another mount elsewhere stays");

	printf("-- limits\n");
	int made = 0;
	for (int i = 0; i < 40; i++)
		made += view(app, new_target(c, 100 + i)) == 0;
	refused("one more than a user may have", app, new_target(c, 150), M_ENOSPC);
	user = 502;
	chown(views, 502, 20);
	int others = 0;
	for (int i = 0; i < 40; i++)
	{
		new_target(c, 200 + i);
		chown(c, 502, 20);
		others += view(app, c) == 0;
	}
	chown(views, 503, 20);
	user = 503;
	new_target(c, 250);
	chown(c, 503, 20);
	refused("a third user's first, with all taken", app, c, M_ENOSPC);
	user = 501;
	chown(views, 501, 20);
	CHECK(made == 32 && others == 32, "32 each: %d and %d", made, others);
	new_target(c, 100);
	CHECK(null_view_unmount(c, 0, 501) == 0 && view(app, c) == 0, "one away, one more");
	for (int i = 0; i < 40; i++)
	{
		null_view_unmount(new_target(c, 100 + i), 0, 0);
		sprintf(c, "%s/%08X-0000-4000-8000-00000000BEEF", views, 200 + i);
		null_view_unmount(c, 0, 0);
	}
	CHECK(mounts_on(views) == 0, "all gone: %d", mounts_on(views));

	printf("-- the lock\n");
	{
		int up[2];
		char x;
		pipe(up);
		pid_t pid = fork();
		if (pid == 0)
		{
			int fd = open("/proc/self/ns/mnt", O_RDONLY);
			flock(fd, LOCK_EX);
			write(up[1], "x", 1);
			pause();
		}
		read(up[0], &x, 1);
		time_t began = time(NULL);
		new_target(c, 300);
		ret = view(app, c);
		CHECK(ret == -M_EBUSY && time(NULL) - began <= 3 && mounts_on(c) == 0, "held by another: refused after two seconds: %ld", ret);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		CHECK(view(app, c) == 0 && null_view_unmount(c, 0, 501) == 0, "its holder killed: free");
	}

	printf("-- killed in the middle, %d s\n", seconds);
	{
		int rounds = 0, half = 0, there = 0;
		new_target(c, 301);
		for (time_t end = time(NULL) + seconds; time(NULL) < end; rounds++)
		{
			pid_t pid = fork();
			if (pid == 0)
				for (;;)
				{
					view(app, c);
					null_view_unmount(c, 1, 501);
				}
			usleep(200 + rand() % 3000);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			int n = mounts_on(c); // (none, or both; or the empty rest of one half taken away)
			sprintf(a, "%s/d/An App.app/file", c);
			there += n == 2;
			if (n > 2 || (n == 2 && stat(a, &st) != 0))
				half++;
			while (mounts_on(c) && null_view_unmount(c, 1, 501) == 0)
				;
			if (mounts_on(c))
			{
				half++;
				break;
			}
		}
		CHECK(half == 0 && rounds > 100, "%d times: %d whole views left, %d others", rounds, there, half);
		CHECK(view(app, c) == 0 && null_view_unmount(c, 0, 501) == 0, "and the next one works");
	}

	printf("-- AppTranslocation swapped for a link meanwhile, %d s\n", seconds);
	{
		int tries = 0, good = 0, wrong = 0;
		pthread_t thread;
		strcpy(swapped, views);
		sprintf(aside, "%s/T/aside", top);
		sprintf(elsewhere, "%s/elsewhere", top);
		make(elsewhere, 0755, 501);
		new_target(c, 302);
		sprintf(a, "%s/00000%X-0000-4000-8000-00000000BEEF", elsewhere, 302);
		make(a, 0755, 501);
		pthread_create(&thread, NULL, swap, NULL);
		for (time_t end = time(NULL) + seconds; time(NULL) < end; tries++)
		{
			ret = view(app, c);
			good += ret == 0;
			wrong += mounts_on(elsewhere) != 0;
			null_view_unmount(c, 1, 501);
			wrong += mounts_on(elsewhere) != 0;
		}
		stop = 1;
		pthread_join(thread, NULL);
		CHECK(wrong == 0 && good > 10 && good < tries, "%d tries, %d made, %d in the wrong place", tries, good, wrong);
		// and taking away: the other place has a mount of its own, which has to stay
		mount("other", a, "tmpfs", 0, NULL);
		stop = 0;
		pthread_create(&thread, NULL, swap, NULL);
		int gone = 0;
		for (time_t end = time(NULL) + seconds; time(NULL) < end; tries++)
		{
			view(app, c);
			null_view_unmount(c, 1, 501);
			gone += mounts_on(a) != 1;
		}
		stop = 1;
		pthread_join(thread, NULL);
		CHECK(gone == 0, "the mount in the other place stays (%d times not)", gone);
	}
	DONE();
}
