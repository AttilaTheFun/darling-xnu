#include <darling/emulation/xnu_syscall/bsd/impl/select/poll.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockuser.h>

struct ppoll_timespec {
    long    tv_sec;         /* seconds */
    long    tv_nsec;        /* nanoseconds */
};

struct pollfd {
	int fd;
	short events;
	short revents;
};

static long sys_poll_common(struct pollfd* fds, unsigned int nfds, int timeout, bool cancelable);

long sys_poll(struct pollfd* fds, unsigned int nfds, int timeout)
{
	CANCELATION_POINT();
	return sys_poll_common(fds, nfds, timeout, true);
}

long sys_poll_nocancel(struct pollfd* fds, unsigned int nfds, int timeout)
{
	return sys_poll_common(fds, nfds, timeout, false);
}

static long sys_poll_common(struct pollfd* fds, unsigned int nfds, int timeout, bool cancelable)
{
	int ret;

	for (unsigned int i = 0; fds != NULL && i < nfds && nfds <= SOCKUSER_FDS; ++i) {
		// (macOS' poll() makes a knote for each, and none for one that asks for nothing. Its select() makes no such use.)
		if (fds[i].fd >= 0 && fds[i].events != 0)
			sockuser_used(fds[i].fd);
	}

	#if defined(__NR_poll)
		ret = LINUX_SYSCALL_C(cancelable, __NR_poll, fds, nfds, timeout);
	#else
		// Bug fix: tv_sec / tv_nsec were swapped. Linux uses ppoll() when
		// __NR_poll is unavailable (arm64). The poll() timeout argument is in
		// MILLISECONDS — split into seconds and nanoseconds-within-second.
		struct ppoll_timespec timeout_ts = {
			.tv_sec  = timeout / 1000,
			.tv_nsec = (long)(timeout % 1000) * 1000000L
		};

		ret = LINUX_SYSCALL_C(cancelable, __NR_ppoll, fds, nfds, (timeout < 0) ? NULL : &timeout_ts, NULL);
	#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
