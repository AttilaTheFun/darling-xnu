#include <darling/emulation/xnu_syscall/bsd/impl/unistd/faccessat.h>

#include <sys/errno.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

extern char* strcpy(char* dst, const char* src);

long sys_faccessat(int fd, const char* filename, int amode, int flag)
{
	int ret;

	struct vchroot_expand_args vc;
	int linux_flags;

	// XNU reports a bad path pointer as EFAULT (the iOS simulator's libsystem_darwin calls access(NULL, 0))
	if (filename == 0)
		return -EFAULT;

	vc.flags = (flag & (BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_SYMLINK_NOFOLLOW_ANY)) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);

	// XNU answers EFAULT for a NULL path (os_variant asks access(NULL) when IPHONE_SIMULATOR_ROOT is unset)
	if (!filename)
		return -EFAULT;

	strcpy(vc.path, filename);

	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	linux_flags = atflags_bsd_to_linux(flag);
	if (linux_flags == LINUX_AT_INVALID)
		return -EINVAL;

	// Linux's faccessat has no flags, and asks for the real user, which is always Linux's root here. faccessat2 (Linux 5.8)
	// asks for the one files are opened with, as open would.
	ret = LINUX_SYSCALL(439 /* faccessat2 */, vc.dfd, vc.path, amode, linux_flags | 0x200 /* AT_EACCESS */);
	if (ret == -LINUX_ENOSYS)
		ret = LINUX_SYSCALL(__NR_faccessat, vc.dfd, vc.path, amode, linux_flags);

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
