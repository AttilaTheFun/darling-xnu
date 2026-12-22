#include <darling/emulation/linux_premigration/ext/sys/epoll.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

extern long cerror(int __err);
extern void darling_fdcheck_timerfd(int fd, const char* how); // close.c (DARLING_FDCHECK, juicebox#179)

static int epoll_ctl_1(int __epfd, int __op, int __fd, struct epoll_event *__event)
{
	int rv;

	rv = LINUX_SYSCALL(__NR_epoll_ctl, __epfd, __op, __fd,
			__event);
	if (rv < 0)
	{
		cerror(errno_linux_to_bsd(-rv));
		return -1;
	}

	return rv;
}

// libkqueue's timer filter taking its own timerfd out of its epoll set
VISIBLE
int __epoll_ctl_for_kqueue_timer(int __epfd, int __op, int __fd, struct epoll_event *__event)
{
	return epoll_ctl_1(__epfd, __op, __fd, __event);
}

VISIBLE
int epoll_ctl (int __epfd, int __op, int __fd,
		struct epoll_event *__event)
{
	if (__op == 2 /* EPOLL_CTL_DEL */)
		darling_fdcheck_timerfd(__fd, "epoll_ctl DEL");
	return epoll_ctl_1(__epfd, __op, __fd, __event);
}
