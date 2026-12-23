#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchown.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

long sys_fchown(int fd, int uid, int gid)
{
	int ret;

#ifdef __NR_fchown32
	ret = LINUX_SYSCALL(__NR_fchown32, fd, uid, gid);
#else
	ret = LINUX_SYSCALL(__NR_fchown, fd, uid, gid);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	// (a service's or root's failure stays unsaid, as when this did nothing: see __files_have_owners)
	return ret < 0 && !__files_have_owners() ? 0 : ret;
}
