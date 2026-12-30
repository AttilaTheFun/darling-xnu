#include <darling/emulation/xnu_syscall/bsd/impl/network/accept.h>

#include <stddef.h>
#include <sys/fcntl.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/network/socket.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socket.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/fd_wait.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockuser.h>

static long sys_accept_common(int fd, void* from, int* socklen, bool cancelable);

long sys_accept(int fd, void* from, int* socklen)
{
	CANCELATION_POINT();
	return sys_accept_common(fd, from, socklen, true);
}

long sys_accept_nocancel(int fd, void* from, int* socklen)
{
	return sys_accept_common(fd, from, socklen, false);
}

static long sys_accept_common(int fd, void* from, int* socklen, bool cancelable)
{
	int ret;
	struct sockaddr_fixup* fixed;
	int capacity = (from != NULL && socklen != NULL) ? *socklen : 0;

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL_C(cancelable, __NR_socketcall, LINUX_SYS_ACCEPT, ((long[6]) { fd, from, socklen }));
#else
	ret = fd_wait_syscall(cancelable, fd, (long) from, (long) socklen, 0, 0, 0, __NR_accept);
#endif

	if (ret == FD_WAIT_CLOSED_SOCKET || ret == FD_WAIT_CLOSED_PIPE)
		ret = -ECONNABORTED;
	else if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else if ((ret = nofile_limit_check_new(ret)) >= 0)
	{
		int accepted_fd = ret;
		sockuser_accepted(accepted_fd);

		if (from != NULL && socklen != NULL)
		{
			fixed = (struct sockaddr_fixup*) from;
			int conv = sockaddr_fixup_from_linux(fixed, from, *socklen, capacity);
			if (conv < 0)
			{
				// the caller never sees the new descriptor, so don't leak it
				close_internal(accepted_fd);
				return conv;
			}
			*socklen = conv;
		}

		// ... and SO_NOSIGPIPE, which also drops a stale option of the number
		// (XNU's sonewconn() copies the listener's so_flags, SOF_NOSIGPIPE among them)
		socket_nosigpipe_close(accepted_fd);
		if (NOSIGPIPE_ACTIVE()) {
			int on = 0;
			if (socket_nosigpipe_get(fd, &on) == 0 && on)
				socket_nosigpipe_set(accepted_fd, 1);
		}

		// on macOS (and BSD), accept-ed sockets inherit O_NONBLOCK
		int parent_flags = sys_fcntl_nocancel(fd, F_GETFL, 0);
		int child_flags = sys_fcntl_nocancel(accepted_fd, F_GETFL, 0);
		// we silently ignore errors we get from fcntl (it's probably fine; fnctl shouldn't fail here)
		if (parent_flags >= 0 && child_flags >= 0 && (parent_flags & BSD_O_NONBLOCK) != 0) {
			sys_fcntl_nocancel(accepted_fd, F_SETFL, child_flags | BSD_O_NONBLOCK);
		}
	}

	return ret;
}
