#include <darling/emulation/xnu_syscall/bsd/impl/stat/lstat.h>

#include <sys/errno.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h> // x86Sim
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

long sys_lstat(const char* path, struct stat* stat)
{
	int ret;
	struct linux_stat lstat;
	struct vchroot_expand_args vc;

	if (!path)
		return -EFAULT;

	vc.flags = 0;
	vc.dfd = get_perthread_wd();
	
	strcpy(vc.path, path);

	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	ret = linux_stat_at(LINUX_AT_FDCWD, vc.path, LINUX_AT_SYMLINK_NOFOLLOW, &lstat);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	stat_unique_file_id(LINUX_AT_FDCWD, vc.path, LINUX_AT_SYMLINK_NOFOLLOW, &lstat);
	stat_linux_to_bsd(&lstat, stat);

	return 0;
}

long sys_lstat64(const char* path, darling_stat64_t* stat)
{
	int ret;
	struct linux_stat lstat;
	struct vchroot_expand_args vc;

	if (!path)
		return -EFAULT;

	vc.flags = 0;
	vc.dfd = get_perthread_wd();
	
	strcpy(vc.path, path);

	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	ret = linux_stat_at(LINUX_AT_FDCWD, vc.path, LINUX_AT_SYMLINK_NOFOLLOW, &lstat);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	stat_unique_file_id(LINUX_AT_FDCWD, vc.path, LINUX_AT_SYMLINK_NOFOLLOW, &lstat);
	stat_linux_to_bsd64(&lstat, stat);
	if ((lstat.st_mode & 0170000) != 0120000) // x86Sim: chflags flags (none on symlinks)
	{
		struct x86sim_bsdflags kept = x86sim_bsdflags_kept_at(vc.dfd, vc.path, 1);
		stat_set_bsdflags64(stat, &kept);
	}

	return 0;
}
