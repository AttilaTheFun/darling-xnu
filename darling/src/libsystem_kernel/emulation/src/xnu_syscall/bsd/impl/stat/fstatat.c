#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>

#include <sys/errno.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h> // x86Sim
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

extern char* strcpy(char* dst, const char* src);

long sys_fstatat(int fd, const char* path, struct stat* stat, int flag)
{
	int ret;
	struct linux_stat lstat;
	int linux_flags;

	if (!path)
		return -EFAULT;

	struct vchroot_expand_args vc;
	vc.flags = (flag & (BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_SYMLINK_NOFOLLOW_ANY)) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);

	strcpy(vc.path, path);
	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	linux_flags = atflags_bsd_to_linux(flag);
	if (linux_flags == LINUX_AT_INVALID)
		return -EINVAL;

	ret = linux_stat_at(vc.dfd, vc.path, linux_flags, &lstat);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	stat_unique_file_id(vc.dfd, vc.path, linux_flags, &lstat);
	stat_linux_to_bsd(&lstat, stat);

	return 0;
}

long sys_fstatat64(int fd, const char* path, darling_stat64_t* stat, int flag)
{
	int ret;
	struct linux_stat lstat;
	int linux_flags;

	if (!path)
		return -EFAULT;

	struct vchroot_expand_args vc;
	vc.flags = (flag & (BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_SYMLINK_NOFOLLOW_ANY)) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);

	strcpy(vc.path, path);
	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	linux_flags = atflags_bsd_to_linux(flag);
	if (linux_flags == LINUX_AT_INVALID)
		return -EINVAL;

	ret = linux_stat_at(vc.dfd, vc.path, linux_flags, &lstat);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	stat_unique_file_id(vc.dfd, vc.path, linux_flags, &lstat);
	stat_linux_to_bsd64(&lstat, stat);
	if ((lstat.st_mode & 0170000) != 0120000) // x86Sim: chflags flags (none on symlinks)
	{
		struct x86sim_bsdflags kept = x86sim_bsdflags_kept_at(vc.dfd, vc.path, linux_flags & LINUX_AT_SYMLINK_NOFOLLOW);
		stat_set_bsdflags64(stat, &kept);
	}

	return 0;
}
