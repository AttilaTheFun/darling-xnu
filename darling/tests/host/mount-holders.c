// Who holds a volume (mount_holders.c), against the real kernel: in a mount namespace of its own, as root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "check.h"

int mount_is_held(const char* host_path);
int mount_take_off(const char* host_path);

enum { TIMES = 10 };
static char place[] = "/tmp/mount-holders.XXXXXX", at[64], file[80], sign[80], on[80], aside[64];

static void make(void)
{
	if (mount("holders", at, "tmpfs", MS_NOSUID | MS_NODEV, "size=1m") != 0)
		perror("mount"), exit(2);
	int fd = open(file, O_CREAT | O_WRONLY, 0755);
	write(fd, "hello\n", 6);
	close(fd);
	symlink("file", sign);
	mkdir(on, 0755);
	mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
}

static int there(void) { return access(file, F_OK) == 0; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

// a process that does this and waits
static pid_t holder(void (*what)(void))
{
	int ready[2];
	char byte;
	pipe(ready);
	pid_t pid = fork();
	if (pid == 0)
	{
		what();
		write(ready[1], "", 1);
		for (;;)
			pause();
	}
	close(ready[1]);
	read(ready[0], &byte, 1);
	close(ready[0]);
	return pid;
}
static void done(pid_t pid) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); }

static void opens(void) { open(file, O_RDONLY); }
static void is_in_it(void) { chdir(at); }
static void maps(void) { int fd = open(file, O_RDONLY); mmap(NULL, 6, PROT_READ, MAP_PRIVATE, fd, 0); close(fd); }
static void has_it_as_root(void) { chroot(at); }
static void opens_a_link(void) { open(sign, O_PATH | O_NOFOLLOW); }
static void has_a_place(void) { open(file, O_PATH); }
static void looks(void) { if (fork() == 0) for (;;) { struct stat about; int fd = open(file, O_PATH | O_CLOEXEC); fstat(fd, &about); close(fd); stat(at, &about); } }
// makes files there all the time, each with a new name, and counts those it was let make
static struct { volatile int go, busy, made; } *shared;
static void makes(void)
{
	if (fork() != 0)
		return;
	for (;;)
	{
		shared->busy = 1;
		__sync_synchronize();
		if (shared->go)
		{
			char name[96];
			snprintf(name, sizeof(name), "%s/new.%d", at, shared->made);
			int fd = open(name, O_CREAT | O_EXCL | O_WRONLY, 0644);
			if (fd >= 0 && write(fd, "x", 1) == 1 && close(fd) == 0)
				shared->made++;
		}
		__sync_synchronize();
		shared->busy = 0;
		if (!shared->go)
			usleep(100);
	}
}
static void makes_there(void) { setpgid(0, 0); makes(); }
static void stop(void) { shared->go = 0; __sync_synchronize(); while (shared->busy) ; }
static int take_away_new(void) // how many there are
{
	int count = 0;
	char name[96];
	for (;; count++)
	{
		snprintf(name, sizeof(name), "%s/new.%d", at, count);
		if (unlink(name) != 0)
			return count;
	}
}
static void opens_and_closes(void) { if (fork() == 0) for (;;) { int fd = open(file, O_RDONLY); if (fd >= 0) { char byte; read(fd, &byte, 1); close(fd); } } }

int main(void)
{
	if (geteuid() != 0 || unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
	{
		printf("skipped: needs root and a mount namespace of its own\n");
		return 0;
	}
	mkdtemp(place);
	chmod(place, 0755); // (for the one that isn't root)
	snprintf(at, sizeof(at), "%s/volume", place);
	snprintf(aside, sizeof(aside), "%s/aside", place);
	snprintf(file, sizeof(file), "%s/file", at);
	snprintf(on, sizeof(on), "%s/on", at);
	snprintf(sign, sizeof(sign), "%s/link", at);
	mkdir(at, 0755);
	mkdir(aside, 0755);
	setpgid(0, 0);

	make();
	setvbuf(stdout, NULL, _IOLBF, 0);
	double before = now();
	CHECK(mount_is_held(at) == 0, "nobody has it");
	printf("looked up in %.1f ms\n", now() - before);
	CHECK(mount_is_held(place) == -EINVAL && mount_is_held("/none") == -ENOENT, "a folder that nothing is mounted on, and none");
	static const struct { void (*what)(void); const char* said; } holders[] = { { opens, "an open file" }, { is_in_it, "a working directory" }, { has_it_as_root, "a root" }, { maps, "a mapped file" }, { opens_a_link, "an open symbolic link" } };
	for (int i = 0; i < 5; i++)
	{
		pid_t pid = holder(holders[i].what);
		CHECK(mount_is_held(at) == 1 && mount_take_off(at) == -EBUSY && there(), holders[i].said);
		CHECK(umount2(at, 0) != 0 && errno == EBUSY && there(), "... which Linux still says as well");
		done(pid);
		CHECK(mount_is_held(at) == 0, "... let go");
	}
	pid_t other = fork(), seen;
	int status = 0;
	if (other == 0)
	{
		setgid(501), setuid(501);
		_exit(access(file, F_OK) == 0 && mount_is_held(at) == -EACCES ? 0 : 1);
	}
	seen = waitpid(other, &status, 0);
	CHECK(seen == other && status == 0, "asked by one who may not look at every process: can't be told");
	pid_t walker = holder(has_a_place);
	CHECK(mount_is_held(at) == 0, "a place on a path, as a call has it while it looks for a file: not held");
	done(walker);
	mount("another", on, "tmpfs", 0, "size=1m");
	CHECK(mount_take_off(at) == -EBUSY && there(), "another volume mounted on it");
	umount(on);
	mount(at, aside, NULL, MS_BIND, NULL);
	CHECK(mount_take_off(at) == -EINVAL && there(), "mounted elsewhere too: can't be told");
	umount(aside);
	mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NODEV, NULL);
	CHECK(mount_take_off(at) == -EINVAL && there(), "one that can be written to: not for us");
	mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
	CHECK(mount_take_off(at) == 0 && !there(), "taken off");
	CHECK(umount2(at, 0) != 0 && errno == EINVAL, "... and nothing of ours is left there");

	// asked about all the time, by more programs than there are processors
	long processors = sysconf(_SC_NPROCESSORS_ONLN);
	int count = processors * 2, refused = 0, plain = 0;
	double longest = 0;
	pid_t group = fork();
	if (group == 0)
	{
		setpgid(0, 0);
		for (int i = 0; i < count; i++)
			looks();
		for (;;)
			pause();
	}
	usleep(100000);
	for (int i = 0; i < TIMES; i++)
	{
		make();
		usleep(2000);
		double from = now();
		if (umount2(at, 0) == 0)
		{
			plain++;
			continue;
		}
		int ret = mount_take_off(at);
		double took = now() - from;
		if (took > longest)
			longest = took;
		if (ret != 0 || there() || umount2(at, 0) == 0)
		{
			refused++;
			umount2(at, MNT_DETACH);
		}
	}
	kill(-group, SIGKILL);
	waitpid(group, NULL, 0);
	printf("asked about by %d: Linux let %d of %d go, %d refused, the longest took %.1f ms\n", count, plain, TIMES, refused, longest);
	CHECK(refused == 0, "asked about all the time: gone each time");

	// opened all the time: taken off, or refused and still there
	group = fork();
	if (group == 0)
	{
		setpgid(0, 0);
		for (int i = 0; i < 4; i++)
			opens_and_closes();
		for (;;)
			pause();
	}
	shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	pid_t maker = holder(makes_there);
	int off = 0, back = 0, lost = 0, hidden = 0, made = 0;
	for (int i = 0; i < TIMES; i++)
	{
		make();
		shared->made = 0;
		shared->go = 1;
		usleep(1000);
		int ret = mount_take_off(at);
		usleep(1000);
		stop();
		if (ret == 0 && !there())
			off++;
		else if (there())
			back++;
		else
			lost++;
		if (ret != 0)
			umount2(at, MNT_DETACH);
		// what was made there is there: below the volume only if that is gone
		made += shared->made;
		int found = take_away_new();
		hidden += ret == 0 ? found != shared->made : found + shared->made != 0;
	}
	kill(-group, SIGKILL);
	kill(-maker, SIGKILL);
	waitpid(group, NULL, 0);
	waitpid(maker, NULL, 0);
	printf("made there meanwhile: %d files\n", made);
	CHECK(hidden == 0, "a file made there is never lost");
	printf("opened all the time: %d taken off, %d refused and there, %d refused and gone\n", off, back, lost);
	CHECK(lost == 0 && off + back == TIMES, "opened all the time: gone or in its place");
	rmdir(at);
	rmdir(aside);
	rmdir(place);
	DONE();
}
