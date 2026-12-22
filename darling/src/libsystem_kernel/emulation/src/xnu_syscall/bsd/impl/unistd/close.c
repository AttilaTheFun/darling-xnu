#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/other/mach/foreign_hook.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/linux_premigration/ext/for-libkqueue.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/socktables.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockextra.h>
#include <darling/emulation/xnu_syscall/bsd/impl/select/select.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <_libkernel_init.h>

__attribute__((weak))
__attribute__((visibility("default")))
int kqueue_close(int kq)
{
	FOREIGN_HOOK(int (*)(int), foreign, "__darling_sim_kqueue_close");
	return foreign ? foreign(kq) : 0;
}

__attribute__((weak))
__attribute__((visibility("default")))
void kqueue_closed_fd(int fd)
{
	FOREIGN_HOOK(void (*)(int), foreign, "__darling_sim_kqueue_closed_fd");
	if (foreign)
		foreign(fd);
}

// juicebox (DARLING_FDCHECK, juicebox#179): a Darwin program has no epoll, timerfd or eventfd of its own; Darling's
// internals (libkqueue's kqueues, timers and wake-ups) do. A close() or dup2() over one of them from the program is a
// stray close: it takes the descriptor from under its owner (a timer's timerfd closed falls out of its kqueue's epoll
// set, and the timer never fires). With DARLING_FDCHECK=log in the environment such a close is said, with the
// caller's return addresses; with DARLING_FDCHECK=refuse it is also refused (EBADF), the descriptor left to its owner.
// Off unless set.
static int fdcheck_mode = -1; // -1: not read yet; 0 off; 1 log; 2 refuse

static int fdcheck_same(const char* a, const char* b)
{
	while (*a && *a == *b)
		a++, b++;
	return *a == *b;
}

static int fdcheck_read_mode(void)
{
	char buf[8192];
	int fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, "/proc/self/environ", 0 /* O_RDONLY */, 0);
	if (fd < 0)
		return 0;
	long n = LINUX_SYSCALL(__NR_read, fd, buf, sizeof(buf) - 1);
	LINUX_SYSCALL1(__NR_close, fd);
	if (n <= 0)
		return 0;
	buf[n] = 0;
	static const char key[] = "DARLING_FDCHECK=";
	for (long i = 0; i < n; i += __simple_strlen(buf + i) + 1) {
		const char* e = buf + i;
		int match = 1;
		for (int k = 0; k < (int) sizeof(key) - 1; k++)
			if (e[k] != key[k]) { match = 0; break; }
		if (match)
			return e[sizeof(key) - 1] == 'r' ? 2 : 1;
	}
	return 0;
}

// 0: the close may go ahead; nonzero: refused
__attribute__((noinline))
int darling_fdcheck_close(int fd, const char* how)
{
	if (fdcheck_mode < 0)
		fdcheck_mode = fdcheck_read_mode();
	if (fdcheck_mode == 0 || fd < 0)
		return 0;
	char path[48], target[64];
	__simple_sprintf(path, "/proc/self/fd/%d", fd);
	long n = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, path, target, sizeof(target) - 1);
	if (n <= 0)
		return 0;
	target[n] = 0;
	const char* kind = 0;
	if (fdcheck_same(target, "anon_inode:[eventpoll]")) kind = "an epoll";
	else if (fdcheck_same(target, "anon_inode:[timerfd]")) kind = "a timerfd";
	else if (fdcheck_same(target, "anon_inode:[eventfd]")) kind = "an eventfd";
	if (!kind)
		return 0;
	// (to the program's own stderr, where a CI step's log has it)
	char line[400];
	int len = __simple_snprintf(line, sizeof(line), "darling fdcheck: %s(%d) of %s, which only Darling's internals own: a "
		"stray close%s (pid %d; from %p %p %p %p)\n", how, fd, kind, fdcheck_mode == 2 ? ", refused" : "",
		(int) LINUX_SYSCALL0(__NR_getpid), __builtin_return_address(0), __builtin_return_address(1),
		__builtin_return_address(2), __builtin_return_address(3));
	if (len > 0)
		LINUX_SYSCALL(__NR_write, 2, line, len < (int) sizeof(line) ? len : (int) sizeof(line) - 1);
	return fdcheck_mode == 2;
}

// (juicebox#179, DARLING_FDCHECK) libkqueue's timer filter owns its timerfds: they are closed, or taken out of their
// kqueue's epoll set, only by it (through __close_for_kqueue_timer and __epoll_ctl_for_kqueue_timer). A timerfd closed
// or deleted from an epoll set anywhere else in Darling is a stray: the timer it belonged to never fires again.
__attribute__((noinline))
void darling_fdcheck_timerfd(int fd, const char* how)
{
	if (fdcheck_mode < 0)
		fdcheck_mode = fdcheck_read_mode();
	if (fdcheck_mode == 0 || fd < 0)
		return;
	char path[48], target[64];
	__simple_sprintf(path, "/proc/self/fd/%d", fd);
	long n = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, path, target, sizeof(target) - 1);
	if (n <= 0)
		return;
	target[n] = 0;
	if (!fdcheck_same(target, "anon_inode:[timerfd]"))
		return;
	char line[400];
	int len = __simple_snprintf(line, sizeof(line), "darling fdcheck: %s(%d) of a timerfd outside libkqueue's timer "
		"filter: a stray (pid %d; from %p %p %p %p)\n", how, fd, (int) LINUX_SYSCALL0(__NR_getpid),
		__builtin_return_address(0), __builtin_return_address(1), __builtin_return_address(2), __builtin_return_address(3));
	if (len > 0)
		LINUX_SYSCALL(__NR_write, 2, line, len < (int) sizeof(line) ? len : (int) sizeof(line) - 1);
}

long sys_close(int fd)
{
	CANCELATION_POINT();
	return sys_close_nocancel(fd);
}

long sys_close_nocancel(int fd)
{
	int ret;

	if (guard_table_check(fd, guard_flag_prevent_close)) {
		// we should crash, actually.
		// for now, let's silently (as far as the caller is concerned) ignore it.
		__simple_kprintf("*** Someone tried to close a guarded FD (%d) via close! ***", fd);
		return 0;
	}

	// x86Sim: the weak kqueue_close()/kqueue_closed_fd() above (libkqueue overrides them; the simulator's
	// libkqueue_sim is reached by its foreign hook), not upstream's _libkernel_functions->kqueue_close: a foreign
	// libSystem's table (version 5+, the iOS simulator's) has its own fields in the Darling-only slots
	if (kqueue_close(fd)) {
		// this FD belongs to libkqueue and it will take care of closing it
		return 0;
	}

	if (darling_fdcheck_close(fd, "close"))
		return -EBADF;

	socket_tables_close(fd);
	sockextra_closed(fd); // x86Sim
	select_fd_closed(fd); // x86Sim: wakes a select() watching it (select.c)
	// Forget BPF device state first, so that a descriptor number reused by
	// another thread right after the close is not taken for the device.
	bpf_device_close(fd);

	ret = LINUX_SYSCALL1(__NR_close, fd);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
		kqueue_closed_fd(fd);

	return ret;
}

long close_internal(int fd)
{
	int ret;

	socket_nosigpipe_close(fd);

	ret = LINUX_SYSCALL1(__NR_close, fd);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

// Special variant for libkqueue to avoid recursion into kqueue_close()/kqueue_closed_fd()
__attribute__((visibility("default")))
long __close_for_kqueue(int fd)
{
	darling_fdcheck_timerfd(fd, "libkqueue close");
	return close_internal(fd);
}

// libkqueue's timer filter closing its own timerfd (see darling_fdcheck_timerfd)
__attribute__((visibility("default")))
long __close_for_kqueue_timer(int fd)
{
	return close_internal(fd);
}
