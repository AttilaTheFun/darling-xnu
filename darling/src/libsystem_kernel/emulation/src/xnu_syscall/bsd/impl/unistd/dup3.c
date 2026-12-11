#include <sys/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup3.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup2.h>

#define BSD_O_CLOFORK 0x08000000

// dup3(2), new in Darwin 27 (SYS_dup3, 149): dup2() with O_CLOEXEC and O_CLOFORK for the new descriptor, and EINVAL
// where both descriptors are the same. dup2() does the rest (the target's kqueue, socket and bpf state). O_CLOFORK is
// accepted and not applied: the emulation has no close-on-fork.
long sys_dup3(int fd_from, int fd_to, int flags)
{
	if (flags & ~(BSD_O_CLOEXEC | BSD_O_CLOFORK))
		return -EINVAL;
	if (fd_from == fd_to)
		return -EINVAL;

	long ret = sys_dup2(fd_from, fd_to);
	if (ret < 0)
		return ret;

	if (flags & BSD_O_CLOEXEC) {
		int r = LINUX_SYSCALL(__NR_fcntl, fd_to, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
		if (r < 0) {
			close_internal(fd_to);
			return errno_linux_to_bsd(r);
		}
	}
	return ret;
}
