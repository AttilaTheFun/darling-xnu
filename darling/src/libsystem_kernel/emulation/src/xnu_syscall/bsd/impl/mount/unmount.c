#include <darling/emulation/xnu_syscall/bsd/impl/mount/unmount.h>

#include <stddef.h>
#include <sys/errno.h>
#include <sys/time.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/disk/disk_volume.h>
#include <darling/emulation/xnu_syscall/bsd/helper/mount/mount_holders.h>
#include <darling/emulation/xnu_syscall/bsd/helper/mount/null_view.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/mount_options.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mount_table.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>

#ifndef VARIANT_DYLD
#include <elfcalls.h>
extern struct elf_calls* elfcalls(void);
#endif

extern __SIZE_TYPE__ strlen(const char* s);
extern char* strcpy(char* dst, const char* src);
extern int strcmp(const char* a, const char* b);
extern int strncmp(const char* a, const char* b, __SIZE_TYPE__ n);

#define BSD_MNT_FORCE 0x00080000
#define LINUX_MNT_DETACH 2

// MNT_FORCE unmounts a volume even if it is in use. Linux's MNT_FORCE doesn't (for FUSE it breaks the connection
// and still fails with EBUSY), so a forced unmount is a lazy one: the volume is detached at once and is gone for
// good when the last file on it is closed. The fusermount path does the same with -z.

// the host path `path` expands to, without trailing slashes, as /proc/self/mounts names mount points
static long unmount_host_path(const char* path, struct vchroot_expand_args* vc)
{
	size_t length;
	int ret;

	vc->flags = VCHROOT_FOLLOW;
	vc->dfd = LINUX_AT_FDCWD;
	strcpy(vc->path, path);
	ret = vchroot_expand(vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	length = strlen(vc->path);
	while (length > 1 && vc->path[length - 1] == '/')
		vc->path[--length] = 0;
	return 0;
}

// whether `host_path` is the host path of the guest's "/"
static int unmount_is_guest_root(const char* host_path)
{
	struct vchroot_expand_args root;

	if (unmount_host_path("/", &root) < 0)
		return 0;
	return strcmp(root.path, host_path) == 0;
}

#ifndef VARIANT_DYLD
// Where the host's setuid FUSE helper may be. The process's Linux root is the host's root in some launcher modes and
// the prefix in others, where the host's tree is below /Volumes/SystemRoot.
static const char* const fusermount_paths[] = {
	"/usr/bin/fusermount", "/bin/fusermount", "/usr/bin/fusermount3", "/bin/fusermount3",
	"/Volumes/SystemRoot/usr/bin/fusermount", "/Volumes/SystemRoot/bin/fusermount",
	"/Volumes/SystemRoot/usr/bin/fusermount3", "/Volumes/SystemRoot/bin/fusermount3",
};

// Unmounts the FUSE mount on `host_path` with the host's fusermount, which lets the user who mounted a FUSE
// filesystem unmount it without privileges. Returns 0, -EBUSY if fusermount failed or its result is unknown (the
// caller then looks at the mount table), or -EPERM if it can't be run. `force` asks for a lazy unmount (-z), as for
// umount2 above.
// The calling program sees a child come and go (SIGCHLD); if it reaps it first (SIGCHLD ignored, a handler that
// waits for any child, another thread in wait()), wait4 fails and the result is unknown.
static long unmount_with_fusermount(const char* host_path, int force)
{
	typedef int (*posix_spawn_fn)(int* pid, const char* path, const void* file_actions, const void* attr,
		char* const argv[], char* const envp[]);
	static char env_path[] = "PATH=/usr/bin:/bin";
	char* envp[] = { env_path, NULL };
	posix_spawn_fn spawn = (posix_spawn_fn) elfcalls()->dlsym(NULL, "posix_spawn");
	int pid = -1;
	int status;
	long ret;

	if (spawn == NULL)
		return -EPERM;

	for (size_t i = 0; i < sizeof(fusermount_paths) / sizeof(fusermount_paths[0]); i++)
	{
		const char* argv[] = { "fusermount", "-u", "-q", force ? "-z" : host_path, force ? host_path : NULL, NULL };
		int err = spawn(&pid, fusermount_paths[i], NULL, NULL, (char* const*) argv, envp);
		if (err == 0)
			break;
		pid = -1;
		if (err != LINUX_ENOENT)
			return -EPERM;
	}
	if (pid < 0)
		return -EPERM;

	do
		ret = LINUX_SYSCALL(__NR_wait4, pid, &status, 0, NULL);
	while (ret == -LINUX_EINTR);
	if (ret < 0)
		return -EBUSY;

	// exited normally with status 0
	return (status & 0xffff) == 0 ? 0 : -EBUSY;
}
#endif

// whether a disk's volume is mounted there, and whose the disk is
static int unmount_is_disk(const char* host_path, unsigned int* owner)
{
	char fstype[64], options[128];
	unsigned int flags;

	return mount_table_mount_at(host_path, fstype, sizeof(fstype), options, sizeof(options)) == 0 && disk_volume_is(fstype, &flags, owner);
}

// Linux calls a volume busy while another program's call on it is under way, if only a stat; XNU waits for such a call, and
// calls it busy for an open file or somebody's working directory. Most such calls end within a moment. Where more keep coming,
// or the machine is so busy that they don't end, it is looked up who holds the volume (mount_holders.h); where that can't be
// told, what holds it after half a second is taken for an open file.
static long unmount_when_unused(const char* host_path, int flags)
{
	for (int waited = 0;; waited++)
	{
		long ret = LINUX_SYSCALL(__NR_umount2, host_path, flags);
		if (ret != -LINUX_EBUSY || waited == 500)
			return ret;
		if (waited == 3)
		{
			ret = mount_take_off(host_path);
			if (ret == 0 || ret == -LINUX_EBUSY)
				return ret;
		}
		struct timespec pause = { 0, 1000 * 1000 };
		LINUX_SYSCALL(__NR_nanosleep, &pause, NULL);
	}
}

long sys_unmount(const char* path, int flags)
{
	struct vchroot_expand_args vc;
	char fstype[64];
	char options[512];
	long ret;

	if (path == NULL)
		return -EFAULT;

	ret = unmount_host_path(path, &vc);
	if (ret < 0)
		return ret;

	// The root volume is always in use. Checked first: where the guest may unmount (rootless mode, or Darling
	// started by root), a lazy unmount of it would take the whole prefix away.
	if (unmount_is_guest_root(vc.path))
		return sys_geteuid() == 0 ? -EBUSY : -EPERM;

	// the view of an app at its first start: its owner's to take away, or root's
	ret = null_view_unmount(vc.path, (flags & BSD_MNT_FORCE) != 0, (unsigned int) sys_geteuid());
	if (ret <= 0)
		return ret == 0 ? 0 : errno_linux_to_bsd(ret);

	// (as on macOS, anything else is for root to unmount, or for the user who mounted it: Linux may allow more, where every
	// process of the guest's has the privilege)
	const unsigned int user = (unsigned int) sys_geteuid();
	unsigned int owner = 0;
	const int disk = unmount_is_disk(vc.path, &owner);
	if (disk && (user == 0 || user == owner) && !(flags & BSD_MNT_FORCE) && null_view_shows(vc.path))
		return -EBUSY;
	ret = user != 0 && !(disk && user == owner) ? -LINUX_EPERM : unmount_when_unused(vc.path, (flags & BSD_MNT_FORCE) ? LINUX_MNT_DETACH : 0);
	if (ret == 0)
		return 0;
	if (ret != -LINUX_EPERM && ret != -LINUX_EACCES)
		return errno_linux_to_bsd(ret);

	// Without the privilege to unmount, Linux fails before it checks that the path is a mount point. macOS checks
	// that first, so look it up.
	ret = mount_table_mount_at(vc.path, fstype, sizeof(fstype), options, sizeof(options));
	if (ret < 0)
		return ret;

#ifndef VARIANT_DYLD
	// A FUSE volume can still be unmounted by the user who mounted it, as on macOS a user can unmount the volumes they
	// mounted. Linux and its fusermount know only Linux' user. Where that isn't the guest's user as well (one Linux user for
	// all the guest's), it doesn't say which of them mounted the volume, and only the guest's root may.
	if (strncmp(fstype, "fuse", 4) != 0 || !mount_options_fuse_user_id(options, &owner)
		|| owner != (unsigned int) LINUX_SYSCALL(__NR_getuid) || (user != 0 && user != owner))
		return -EPERM;

	ret = unmount_with_fusermount(vc.path, (flags & BSD_MNT_FORCE) != 0);
	if (ret == -EBUSY && mount_table_mount_at(vc.path, fstype, sizeof(fstype), options, sizeof(options)) == -EINVAL)
		return 0; // gone after all (or the program reaped fusermount before we could)
	return ret;
#else
	return -EPERM;
#endif
}
