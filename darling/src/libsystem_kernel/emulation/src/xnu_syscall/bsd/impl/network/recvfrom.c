#include <darling/emulation/xnu_syscall/bsd/impl/network/recvfrom.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socket.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sostate.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/fd_wait.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockuser.h>

extern void *memcpy(void *dest, const void *src, __SIZE_TYPE__ n);

static long sys_recvfrom_common(int fd, void* buf, unsigned long len,
		int flags, void* from, int* socklen, bool cancelable);

long sys_recvfrom(int fd, void* buf, unsigned long len,
		int flags, void* from, int* socklen)
{
	CANCELATION_POINT();
	return sys_recvfrom_common(fd, buf, len, flags, from, socklen, true);
}

long sys_recvfrom_nocancel(int fd, void* buf, unsigned long len,
		int flags, void* from, int* socklen)
{
	return sys_recvfrom_common(fd, buf, len, flags, from, socklen, false);
}

static long sys_recvfrom_common(int fd, void* buf, unsigned long len,
		int flags, void* from, int* socklen, bool cancelable)
{
	int ret, linux_flags;
	int cap = socklen ? *socklen : 0;
	struct sockaddr_fixup* fixed;

	sockuser_used(fd);
	linux_flags = msgflags_bsd_to_linux(flags);

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL_C(cancelable, __NR_socketcall, LINUX_SYS_RECVFROM, ((long[6]) { fd, buf, len,
			linux_flags, from, socklen }));
#else
	ret = fd_wait_syscall(cancelable, fd, (long) buf, len, linux_flags, (long) from, (long) socklen, __NR_recvfrom);
#endif

	if (ret < 0)
		ret = fd_wait_read_result(fd, ret);
	else if (from != NULL)
	{
		fixed = (struct sockaddr_fixup*) from;
		if ((*socklen = sockaddr_fixup_from_linux(fixed, from, *socklen, cap)) < 0)
			ret = *socklen;
	}

	// the error XNU's soreceive() would return (sostate.h)
	if (ret <= 0 && SOCKET_RECV_HOOKED(ret))
		ret = socket_error_read(fd, ret, flags & BSD_MSG_PEEK, 1);

	return ret;
}
