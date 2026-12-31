// unmount() of what isn't an app's view (unmount.c): who may, by the guest's user and Linux'. Built with the host's headers.
// Nothing is mounted: getuid, umount2, the mount table and fusermount are stand-ins that note what they are asked.
#define _GNU_SOURCE
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "check.h"

long sys_unmount(const char* path, int flags);

static unsigned int guest_user, linux_user;
static int privileged;            // whether Linux lets this process unmount
static const char* type;          // of the mount on the path, or NULL: nothing mounted there
static const char* options;
static int asked_linux, asked_fusermount, lazily;

long sys_geteuid(void) { return guest_user; }
long null_view_unmount(const char* on, int force, unsigned int user) { return 1; /* not a view */ }
int null_view_shows(const char* on) { return 0; }
_Bool disk_volume_is(const char* fstype, unsigned int* flags, unsigned int* owner) { return 0; }

long mount_table_mount_at(const char* on, char* fstype, size_t fstype_size, char* out, size_t out_size)
{
	if (!type)
		return -EINVAL;
	snprintf(fstype, fstype_size, "%s", type);
	snprintf(out, out_size, "%s", options);
	return 0;
}

long __real_linux_syscall(long, long, long, long, long, long, int);
long __wrap_linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
	if (nr == SYS_getuid)
		return linux_user;
	if (nr == SYS_umount2)
	{
		asked_linux++;
		lazily = (a2 & MNT_DETACH) != 0;
		return !privileged ? -EPERM : type ? 0 : -EINVAL;
	}
	return __real_linux_syscall(a1, a2, a3, a4, a5, a6, nr);
}

static int fusermount(pid_t* pid, const char* path, const void* actions, const void* attributes, char* const argv[], char* const envp[])
{
	asked_fusermount++;
	lazily = strcmp(argv[3], "-z") == 0;
	*pid = fork();
	if (*pid == 0)
		_exit(0);
	return 0;
}
static void* find(void* library, const char* name) { return strcmp(name, "posix_spawn") == 0 ? (void*) fusermount : NULL; }
static struct { void* dlopen; void* dlclose; void* (*dlsym)(void*, const char*); } calls = { .dlsym = find }; // (as elfcalls.h begins)
void* elfcalls(void) { return &calls; }

static long unmount(unsigned int guest, unsigned int host, int may, const char* fstype, const char* opts, int flags)
{
	guest_user = guest; linux_user = host; privileged = may; type = fstype; options = opts;
	asked_linux = asked_fusermount = lazily = 0;
	return sys_unmount("/some/volume", flags);
}

enum { FORCE = 0x80000 };
static const char of_root[] = "rw,nosuid,nodev,relatime,user_id=0,group_id=0,allow_other", of_501[] = "rw,nosuid,nodev,relatime,user_id=501,group_id=20",
	of_1000[] = "rw,nosuid,nodev,relatime,user_id=1000,group_id=1000";

int main(void)
{
	// one Linux user, root, for all the guest's users
	CHECK(unmount(501, 0, 1, "fuse.x", of_root, 0) == -EPERM && !asked_linux && !asked_fusermount, "a user, a FUSE volume that root mounted");
	CHECK(unmount(501, 0, 1, "fuse.x", of_root, FORCE) == -EPERM && !asked_linux && !asked_fusermount, "the same by force");
	CHECK(unmount(501, 0, 1, "fuse", of_501, 0) == -EPERM && !asked_linux && !asked_fusermount, "a user, one that Linux' 501 mounted");
	CHECK(unmount(501, 0, 1, "ext4", "rw", 0) == -EPERM && !asked_linux && !asked_fusermount, "a user, a volume that isn't FUSE");
	CHECK(unmount(501, 0, 1, "tmpfs", "rw,user_id=501", 0) == -EPERM && !asked_linux && !asked_fusermount, "a user, one that only looks like it");
	CHECK(unmount(501, 0, 1, NULL, "", 0) == -EINVAL && !asked_linux && !asked_fusermount, "a user, nothing mounted there");
	CHECK(unmount(0, 0, 1, "fuse.x", of_root, 0) == 0 && asked_linux && !asked_fusermount && !lazily, "root, any volume");
	CHECK(unmount(0, 0, 1, "ext4", "rw", FORCE) == 0 && asked_linux && lazily, "root by force");
	CHECK(unmount(0, 0, 0, "fuse.x", of_root, 0) == 0 && asked_fusermount, "root where Linux doesn't let it: fusermount");

	// the guest's user is Linux' too, without privileges
	CHECK(unmount(1000, 1000, 0, "fuse.x", of_1000, 0) == 0 && asked_fusermount == 1 && !lazily, "a user, their own FUSE volume");
	CHECK(unmount(1000, 1000, 0, "fuse.x", of_1000, FORCE) == 0 && asked_fusermount == 1 && lazily, "the same by force");
	CHECK(unmount(1000, 1000, 0, "fuse.x", of_root, 0) == -EPERM && !asked_fusermount, "a user, root's FUSE volume");
	CHECK(unmount(0, 1000, 0, "fuse.x", of_1000, 0) == 0 && asked_fusermount == 1, "the guest's root, the volume of the Linux user it runs as");

	// one Linux user, not root, for all the guest's users
	CHECK(unmount(501, 1000, 0, "fuse.x", of_1000, 0) == -EPERM && !asked_fusermount, "another of the guest's users, that user's volume");
	DONE();
}
