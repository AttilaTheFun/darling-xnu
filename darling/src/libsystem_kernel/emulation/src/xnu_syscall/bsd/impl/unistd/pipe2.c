#include <sys/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pipe2.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

#define BSD_O_CLOFORK 0x08000000

// pipe2(2), new in Darwin 27 (SYS_pipe2, 148): pipe() with O_CLOEXEC, O_CLOFORK and O_NONBLOCK. As with pipe(), the
// descriptors go back in registers (the first as the result, the second in x1/edx) and libSystem's stub stores them:
// returning 0 left the flags in x1, so the caller got O_CLOEXEC (16777216) as its second descriptor. Swift's
// Subprocess makes its pipes with it. O_CLOFORK is accepted and not applied: the emulation has no close-on-fork.
long sys_pipe2(int fd[2], int flags)
{
	if (flags & ~(BSD_O_CLOEXEC | BSD_O_CLOFORK | BSD_O_NONBLOCK))
		return -EINVAL;

	int linux_flags = 0;
	if (flags & BSD_O_CLOEXEC)
		linux_flags |= LINUX_O_CLOEXEC;
	if (flags & BSD_O_NONBLOCK)
		linux_flags |= LINUX_O_NONBLOCK;

	int ends[2];
	int ret = LINUX_SYSCALL(__NR_pipe2, ends, linux_flags);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	if (nofile_limit_exceeded(ends[0]) || nofile_limit_exceeded(ends[1])) {
		close_internal(ends[0]);
		close_internal(ends[1]);
		return -EMFILE;
	}

	fd[0] = ends[0];
	fd[1] = ends[1];

#if defined(__x86_64__)
	__asm__ __volatile__("movl %0, %%edx\n\tmovq %1, %%rdi" :: "m"(fd[1]), "m"(fd) : "edx", "rdi");
#elif defined(__i386__)
	__asm__ __volatile__("movl %0, %%edx" :: "m"(fd[1]) : "edx");
#elif defined(__aarch64__) || defined(__arm64__)
	__asm__ __volatile__("mov x1, %0" :: "r"((unsigned long)(unsigned int)fd[1]) : "x1");
#else
#	warning Missing assembly!
#endif
	return fd[0];
}
