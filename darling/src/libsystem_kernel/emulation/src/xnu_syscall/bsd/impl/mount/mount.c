#include <darling/emulation/xnu_syscall/bsd/impl/mount/mount.h>

#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/disk/disk_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/disk/disk_volume.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>

extern int strcmp(const char* a, const char* b);
extern __SIZE_TYPE__ strlcpy(char* dst, const char* src, __SIZE_TYPE__ size);

#define BSD_MNT_RDONLY           0x00000001
#define BSD_MNT_NOEXEC           0x00000004
#define BSD_MNT_NOSUID           0x00000008
#define BSD_MNT_NODEV            0x00000010
#define BSD_MNT_QUARANTINE       0x00000400
#define BSD_MNT_DONTBROWSE       0x00100000
#define BSD_MNT_IGNORE_OWNERSHIP 0x00200000
#define BSD_MNT_NOFOLLOW         0x08000000
#define BSD_MNT_NOATIME          0x10000000
// (a union, the root, another mount's update or reload... aren't made here)
#define KNOWN (BSD_MNT_RDONLY | BSD_MNT_NOEXEC | BSD_MNT_NOSUID | BSD_MNT_NODEV | BSD_MNT_QUARANTINE | BSD_MNT_DONTBROWSE \
	| BSD_MNT_IGNORE_OWNERSHIP | BSD_MNT_NOFOLLOW | BSD_MNT_NOATIME)

// The volumes that can be mounted here are those of attached disk images, HFS+ and only to read. (nullfs: fmount())
long sys_mount(const char* type, const char* path, int flags, const void* data)
{
	struct vchroot_expand_args on, disk;
	struct linux_stat folder;
	const unsigned int user = (unsigned int) sys_geteuid();
	long ret;

	if (type == NULL || path == NULL || data == NULL)
		return -EFAULT;
	if (strcmp(type, "hfs") != 0)
		return -ENODEV;
	if (flags & ~KNOWN)
		return -ENOTSUP;

	on.flags = flags & BSD_MNT_NOFOLLOW ? 0 : VCHROOT_FOLLOW;
	on.dfd = LINUX_AT_FDCWD;
	if (strlcpy(on.path, path, sizeof(on.path)) >= sizeof(on.path))
		return -ENAMETOOLONG;
	ret = vchroot_expand(&on);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, on.path, &folder, LINUX_AT_SYMLINK_NOFOLLOW);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if ((folder.st_mode & 0170000) != 0040000)
		return -ENOTDIR;
	// (as on a Mac: who isn't root mounts on a folder of their own only)
	if (user != 0 && folder.st_uid != user)
		return -EPERM;

	// (struct hfs_mount_args begins with the device's path)
	const char* device = *(const char* const*) data;
	if (device == NULL)
		return -EFAULT;
	disk.flags = VCHROOT_FOLLOW;
	disk.dfd = LINUX_AT_FDCWD;
	if (strlcpy(disk.path, device, sizeof(disk.path)) >= sizeof(disk.path))
		return -ENAMETOOLONG;
	ret = vchroot_expand(&disk);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (!disk_device_open(disk.path, LINUX_O_RDONLY | LINUX_O_CLOEXEC, &ret))
		return -ENOTBLK;
	if (ret < 0)
		return ret;
	const int blocks = (int) ret;
	struct linux_stat owner; // (whose the image is, for whom root's daemon mounts it)
	if (disk.path[sizeof("/dev/") - 1] != 'd')
		ret = -LINUX_ENOTBLK; // (the character device)
	else if (!(flags & BSD_MNT_RDONLY))
		ret = -LINUX_EROFS;
	else
		ret = LINUX_SYSCALL(__NR_fstat, blocks, &owner);
	if (ret == 0)
		// (it is the disk's owner who is said to have mounted it: "mounted by" in mount's list also when, as usual, root's
		// disk arbitration daemon did it for them)
		ret = disk_volume_mount(disk.path + sizeof("/dev/") - 1, blocks, on.path, (unsigned int) flags & ~BSD_MNT_NOFOLLOW, owner.st_uid);
	close_internal(blocks);
	return ret < 0 ? errno_linux_to_bsd(ret) : 0;
}

long sys_mac_mount(const char* type, const char* path, int flags, const void* data, const void* label)
{
	return sys_mount(type, path, flags, data);
}
