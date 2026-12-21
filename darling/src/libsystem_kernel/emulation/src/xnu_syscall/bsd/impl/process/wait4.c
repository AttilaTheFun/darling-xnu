#include <darling/emulation/xnu_syscall/bsd/impl/process/wait4.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/getrusage.h>

#include <sys/signal.h>
#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/process/wait4.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/ptrace.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>

#include <darlingserver/rpc.h>

extern int getpid(void);

static long sys_wait4_common(int pid, int* status, int options, void* rusage, bool cancelable);

long sys_wait4(int pid, int* status, int options, void* rusage)
{
	CANCELATION_POINT();
	return sys_wait4_common(pid, status, options, rusage, true);
}

long sys_wait4_nocancel(int pid, int* status, int options, void* rusage)
{
	return sys_wait4_common(pid, status, options, rusage, false);
}

static long sys_wait4_common(int pid, int* status, int options, void* rusage, bool cancelable)
{
	int ret, linux_options;
	int mystatus;

	// We always need status even if the caller doesn't
	if (status == NULL)
		status = &mystatus;

	linux_options = waitopts_bsd_to_linux(options);
	// the stops of a child that this process traces are reported whether asked for or not, as in XNU (Linux
	// reports them with WUNTRACED only); a stop of another child that was not asked for is passed over
	const bool untraced = (linux_options & 2 /* WUNTRACED */) != 0;
	linux_options |= 2 /* WUNTRACED */;

restart:
	ret = LINUX_SYSCALL_C(cancelable, __NR_wait4, pid, status, linux_options, rusage);
	if (ret > 0 && (*status & 0xff) == 0x7f && *status != 0xffff)
	{
		// stopped: a child this process traces is reported, with the signal it stopped for (SIGSTOP for a real stop:
		// kill -STOP, job control, a spawn suspended), as XNU reports every stop to the tracer; another's, only if asked
		int32_t stop_signal = 0;
		if (dserver_rpc_ptrace_stop(ret, 3, 0, &stop_signal) >= 0 && stop_signal > 0)
			*status = (signum_bsd_to_linux(stop_signal) << 8) | 0x7f;
		else if (!untraced)
			// (Linux reports a stop once: the next wait has the child's exit, say, which a stop of a child spawned to
			// start suspended came before; answering 0 to a WNOHANG wait there told launchd a child that had ended
			// had not)
			goto restart;
	}
	if (ret == -LINUX_ECHILD)
	{
		// A process this one attached to with ptrace is not a Linux child,
		// but XNU lets the tracer wait for it.
		ret = ptrace_wait_tracee(pid, status, options & BSD_WNOHANG);
		if (ret == 0)
			return 0;
	}
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (ret > 0)
		rusage_maxrss_to_xnu(rusage);

	if ((*status & 0x7f) != 0x7f) // process terminated
	{
		int signum;

		signum = *status & 0x7f;
		*status &= ~0x7f;
		*status |= signum_linux_to_bsd(signum);
	}
	else if (*status == 0xffff) // Linux: __W_CONTINUED
		*status = 0x7f | (0x13 << 8);
	else if ((*status & 0x7f) == 0x7f) // process stopped
	{
		int signal = *status >> 8;
		signal = signum_linux_to_bsd(signal);
		*status = (*status & 0x7f) | (signal << 8);
	}

	return ret;
}
