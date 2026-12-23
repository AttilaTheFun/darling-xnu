#include <darling/emulation/xnu_syscall/bsd/impl/misc/abort_with_payload.h>

#include <sys/signal.h>
#include <sys/errno.h>

#include <darling/emulation/xnu_syscall/bsd/impl/signal/kill.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpid.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

long sys_abort_with_payload(unsigned int reason_namespace, unsigned long long reason_code, void *payload, unsigned int payload_size, const char *reason_string, unsigned long long reason_flags)
{
	__simple_printf("abort_with_payload: reason: %s; code: %lu\n",
	                reason_string ? reason_string : "(null)", reason_code);
	// First raise SIGABRT for the current thread so a coredump / signal
	// handler can run. Then ensure the process actually terminates — caller
	// (dyld's abort_with_payload_wrapper) treats this as __noreturn__ and
	// emits `brk #1` if we ever return.
	// (this process only: kill(0) is its whole process group, and a program that dyld gave up on took the shell that
	// had started it along, and in juicebox's CI the agent that runs the commands, which then hung)
	sys_kill(sys_getpid(), SIGABRT, 1);
	LINUX_SYSCALL1(__NR_exit_group, 128 + SIGABRT);
	__builtin_unreachable();
}

long sys_terminate_with_payload(int pid, unsigned int reason_namespace, unsigned long long reason_code, void *payload, unsigned int payload_size, const char *reason_string, unsigned long long reason_flags)
{
	// XNU: pid must name one other process (no groups); its kill() checks apply
	if (pid <= 0)
		return -EINVAL;
	return sys_kill(pid, SIGKILL, 1);
}
