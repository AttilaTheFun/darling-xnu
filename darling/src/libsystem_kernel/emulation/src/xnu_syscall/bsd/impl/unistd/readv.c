#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readv.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sostate.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/fd_wait.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockuser.h>

static long sys_readv_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable);

long sys_readv(int fd, struct iovec* iovp, unsigned int len)
{
	CANCELATION_POINT();
	return sys_readv_common(fd, iovp, len, true);
}

long sys_readv_nocancel(int fd, struct iovec* iovp, unsigned int len)
{
	return sys_readv_common(fd, iovp, len, false);
}

static long sys_readv_common(int fd, struct iovec* iovp, unsigned int len, bool cancelable)
{
	int ret;

	sockuser_used(fd);
	ret = fd_wait_syscall(cancelable, fd, (long) iovp, len, 0, 0, 0, __NR_readv);
	if (ret < 0)
		ret = fd_wait_read_result(fd, ret);

	// on a socket, the error XNU's soreceive() would return (sostate.h)
	if (ret <= 0 && SOCKET_READ_HOOKED(ret))
		ret = socket_error_read(fd, ret, 0, socket_watchers != 0);

	return ret;
}
