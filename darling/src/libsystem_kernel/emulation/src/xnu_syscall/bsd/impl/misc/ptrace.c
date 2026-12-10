#include <darling/emulation/xnu_syscall/bsd/impl/misc/ptrace.h>

#include <sys/errno.h>
#include <stddef.h>
#include <sys/signal.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/kill.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/wait4.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getppid.h>

#include <darlingserver/rpc.h>

// faster than sys_getpid(), because it caches the PID
extern int getpid(void);

#define TRACEE_MAX 64
#define LINUX_POLLIN 0x0001

struct linux_pollfd_tracee {
	int fd;
	short events;
	short revents;
};

struct linux_timespec_tracee {
	long tv_sec;
	long tv_nsec;
};

// (juicebox) set when this process may be traced the signal way (PT_TRACE_ME, a stop for its tracer): its signals
// then ask darlingserver whether they stop it (ptrace_stop). A hint only (a fork's child has it too): the server says.
bool ptrace_traced_hint;

// Processes this process attached to; 0 marks a free slot.
static int tracees[TRACEE_MAX];

static void tracee_add(int pid)
{
	for (int i = 0; i < TRACEE_MAX; i++)
	{
		if (__atomic_load_n(&tracees[i], __ATOMIC_ACQUIRE) == pid)
			return;
	}
	for (int i = 0; i < TRACEE_MAX; i++)
	{
		int expected = 0;
		if (__atomic_compare_exchange_n(&tracees[i], &expected, pid, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			return;
	}
}

static void tracee_remove(int pid)
{
	for (int i = 0; i < TRACEE_MAX; i++)
	{
		int expected = pid;
		__atomic_compare_exchange_n(&tracees[i], &expected, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
	}
}

// Reads the exit status (Linux wait status format) of a process that has just exited
// from /proc. Returns 0 if it cannot be known, for example because its real parent
// already reaped it.
static int tracee_exit_status(int pid)
{
	char path[32] = "/proc/";
	int len = 6;
	char digits[12];
	int nd = 0;
	for (unsigned v = (unsigned) pid; v != 0; v /= 10)
		digits[nd++] = '0' + (v % 10);
	while (nd > 0)
		path[len++] = digits[--nd];
	const char suffix[] = "/stat";
	for (int i = 0; i < (int) sizeof(suffix); i++)
		path[len++] = suffix[i];

	int fd = sys_open_nocancel(path, BSD_O_RDONLY, 0);
	if (fd < 0)
		return 0;
	char buf[1024];
	int n = sys_read_nocancel(fd, buf, sizeof(buf) - 1);
	close_internal(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';

	// the command name may contain anything, so count fields from the last ')'
	char* p = buf + n;
	while (p > buf && *p != ')')
		p--;
	if (*p != ')')
		return 0;
	p++;

	// fields after the name start at field 3 (state); exit_code is field 52
	int field = 2;
	char state = 0;
	long exit_code = 0;
	while (*p != '\0')
	{
		while (*p == ' ')
			p++;
		if (*p == '\0')
			break;
		field++;
		if (field == 3)
			state = *p;
		if (field == 52)
		{
			for (; *p >= '0' && *p <= '9'; p++)
				exit_code = exit_code * 10 + (*p - '0');
			break;
		}
		while (*p != ' ' && *p != '\0')
			p++;
	}
	return (state == 'Z' && field == 52) ? (int) exit_code : 0;
}

// Whether a process has a handler for a Linux signal (SigCgt in /proc/<pid>/status), which every program of
// Darling's has for SIGNAL_SIGEXC_STOP once it has started; until then the signal would end it.
static bool catches_signal(int pid, int linux_signum)
{
	char path[32] = "/proc/";
	int len = 6;
	char digits[12];
	int nd = 0;
	for (unsigned v = (unsigned) pid; v != 0; v /= 10)
		digits[nd++] = '0' + (v % 10);
	while (nd > 0)
		path[len++] = digits[--nd];
	const char suffix[] = "/status";
	for (int i = 0; i < (int) sizeof(suffix); i++)
		path[len++] = suffix[i];

	int fd = sys_open_nocancel(path, BSD_O_RDONLY, 0);
	if (fd < 0)
		return false;
	char buf[2048];
	int n = sys_read_nocancel(fd, buf, sizeof(buf) - 1);
	close_internal(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';

	const char key[] = "\nSigCgt:";
	for (char* p = buf; *p != '\0'; p++)
	{
		int k = 0;
		while (key[k] != '\0' && p[k] == key[k])
			k++;
		if (key[k] != '\0')
			continue;
		p += k;
		while (*p == ' ' || *p == '\t')
			p++;
		unsigned long long mask = 0;
		for (;; p++)
		{
			if (*p >= '0' && *p <= '9')
				mask = (mask << 4) | (unsigned) (*p - '0');
			else if (*p >= 'a' && *p <= 'f')
				mask = (mask << 4) | (unsigned) (*p - 'a' + 10);
			else
				break;
		}
		return (mask >> (linux_signum - 1)) & 1;
	}
	return false;
}

// A process's state letter (the third field of /proc/<pid>/stat: T when stopped), or 0
static char proc_state(int pid)
{
	char path[32] = "/proc/";
	int len = 6;
	char digits[12];
	int nd = 0;
	for (unsigned v = (unsigned) pid; v != 0; v /= 10)
		digits[nd++] = '0' + (v % 10);
	while (nd > 0)
		path[len++] = digits[--nd];
	const char suffix[] = "/stat";
	for (int i = 0; i < (int) sizeof(suffix); i++)
		path[len++] = suffix[i];

	int fd = sys_open_nocancel(path, BSD_O_RDONLY, 0);
	if (fd < 0)
		return 0;
	char buf[512];
	int n = sys_read_nocancel(fd, buf, sizeof(buf) - 1);
	close_internal(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';
	// the command name may contain anything, so look after the last ')'
	char* p = buf + n;
	while (p > buf && *p != ')')
		p--;
	return (*p == ')' && p[1] == ' ') ? p[2] : 0;
}

// A process's parent (the fourth field of /proc/<pid>/stat), or -1
static int proc_ppid(int pid)
{
	char path[32] = "/proc/";
	int len = 6;
	char digits[12];
	int nd = 0;
	for (unsigned v = (unsigned) pid; v != 0; v /= 10)
		digits[nd++] = '0' + (v % 10);
	while (nd > 0)
		path[len++] = digits[--nd];
	const char suffix[] = "/stat";
	for (int i = 0; i < (int) sizeof(suffix); i++)
		path[len++] = suffix[i];

	int fd = sys_open_nocancel(path, BSD_O_RDONLY, 0);
	if (fd < 0)
		return -1;
	char buf[512];
	int n = sys_read_nocancel(fd, buf, sizeof(buf) - 1);
	close_internal(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	char* p = buf + n;
	while (p > buf && *p != ')')
		p--;
	if (*p != ')' || p[1] != ' ' || p[2] == '\0' || p[3] != ' ')
		return -1;
	int ppid = 0;
	for (p += 4; *p >= '0' && *p <= '9'; p++)
		ppid = ppid * 10 + (*p - '0');
	return ppid;
}

long ptrace_wait_tracee(int pid, int* linux_status, int nohang)
{
	int candidates[TRACEE_MAX];
	struct linux_pollfd_tracee fds[TRACEE_MAX];
	int count = 0;

	if (pid != -1 && pid <= 0)
		return -LINUX_ECHILD;

	for (int i = 0; i < TRACEE_MAX; i++)
	{
		int p = __atomic_load_n(&tracees[i], __ATOMIC_ACQUIRE);
		if (p != 0 && (pid == -1 || pid == p))
			candidates[count++] = p;
	}
	if (count == 0)
		return -LINUX_ECHILD;

	int nfds = 0;
	for (int i = 0; i < count; i++)
	{
		int pidfd = LINUX_SYSCALL(__NR_pidfd_open, candidates[i], 0);
		if (pidfd < 0)
		{
			// gone already, and reaped by its real parent: nothing left to learn about it
			for (int j = 0; j < nfds; j++)
				LINUX_SYSCALL(__NR_close, fds[j].fd);
			tracee_remove(candidates[i]);
			*linux_status = 0;
			return candidates[i];
		}
		candidates[nfds] = candidates[i];
		fds[nfds].fd = pidfd;
		fds[nfds].events = LINUX_POLLIN;
		fds[nfds].revents = 0;
		nfds++;
	}

	struct linux_timespec_tracee zero = { 0, 0 };
	long ret = LINUX_SYSCALL(__NR_ppoll, fds, nfds, nohang ? &zero : NULL, NULL, 8);

	int ready = -1;
	for (int i = 0; i < nfds; i++)
	{
		if (ready < 0 && fds[i].revents != 0)
			ready = i;
		LINUX_SYSCALL(__NR_close, fds[i].fd);
	}

	if (ret < 0)
		return ret;
	if (ret == 0 || ready < 0)
		return 0;

	tracee_remove(candidates[ready]);
	*linux_status = tracee_exit_status(candidates[ready]);
	return candidates[ready];
}

long sys_ptrace(int request, int pid, void* addr, int data)
{
	const char* cmd = NULL;
	int ret = -EINVAL;

	switch (request)
	{
		case XNU_PT_PTRACE_ME:
		{
			// ret = LINUX_SYSCALL(__NR_ptrace, LINUX_PTRACE_TRACEME, pid, addr, data);
			
			// if (ret < 0)
			// 	ret = errno_linux_to_bsd(ret);

			// Use darlingserver mechanisms to set a tracing task (->disallow anyone else to attach)
			ret = dserver_rpc_set_tracer(0, sys_getppid());
			if (ret < 0) {
				__simple_printf("dserver_rpc_set_tracer failed internally: %d", ret);
				__simple_abort();
			}
			ret = errno_linux_to_bsd(-ret);
			
			ptrace_traced_hint = true;
			//return ret;
			cmd = "PT_PTRACE_ME"; break;
		}
		case XNU_PT_KILL:
		{
			ret = sys_kill(pid, SIGKILL, 1);
			// ret = LINUX_SYSCALL(__NR_ptrace, LINUX_PTRACE_KILL, pid, addr, data);
			// if (ret < 0)
			// 	ret = errno_linux_to_bsd(ret);

			// return ret;
			cmd = "PT_KILL"; break;
		}
		case XNU_PT_ATTACHEXC:
		{
			// Use darlingserver mechanisms to set a tracing task (->disallow anyone else to attach)
			ret = dserver_rpc_set_tracer(pid, getpid());
			if (ret < 0) {
				__simple_printf("dserver_rpc_set_tracer failed internally: %d", ret);
				__simple_abort();
			}
			ret = errno_linux_to_bsd(-ret);

			// darlingserver refused the attach (e.g. EBUSY after
			// PT_DENY_ATTACH, when the target's policy enforces it):
			// leave the target alone
			if (ret != 0) {
				cmd = "PT_ATTACHEXC";
				break;
			}

			tracee_add(pid);

			// signals become Mach exceptions first, so that the stop below reaches the debugger as one
			ret = dserver_rpc_ptrace_sigexc(pid, true);
			if (ret < 0) {
				__simple_printf("dserver_rpc_ptrace_sigexc failed internally: %d", ret);
				__simple_abort();
			}
			ret = errno_linux_to_bsd(-ret);

			// the stop XNU sends with PT_ATTACHEXC; a real SIGSTOP would stop the process without telling anyone
			if (catches_signal(pid, SIGNAL_SIGEXC_STOP))
			{
				// a process that was spawned suspended (or stopped) waits in a real Linux stop, where it would never
				// take the signal. It is let go to take it (the kernel runs the handler before any of its own code), and
				// the stop says so (si_value 1): the process suspends its own task before it reports the stop, so it
				// stays held, as XNU keeps a suspended task's suspend count, until a task_resume lets it go
				bool stopped = proc_state(pid) == 'T';
				struct linux_siginfo info;
				__builtin_memset(&info, 0, sizeof(info));
				info.si_signo = SIGNAL_SIGEXC_STOP;
				info.si_code = -1; // SI_QUEUE
				info.si_pid = LINUX_SYSCALL0(__NR_getpid);
				info.si_uid = LINUX_SYSCALL0(__NR_getuid);
				info.si_value = stopped;
				LINUX_SYSCALL(__NR_rt_sigqueueinfo, pid, SIGNAL_SIGEXC_STOP, &info);
				if (stopped)
					sys_kill(pid, SIGCONT, 1);
			}
			else
				sys_kill(pid, SIGSTOP, 1);

			cmd = "PT_ATTACHEXC";
			break;
		}
		case XNU_PT_ATTACH:
		{
			// (juicebox) only by the target's parent: another tracer's wait could not see the stops (ENOTSUP until it can)
			if (proc_ppid(pid) != getpid())
			{
				ret = -ENOTSUP;
				cmd = "PT_ATTACH";
				break;
			}
			ret = dserver_rpc_set_tracer(pid, getpid());
			if (ret < 0) {
				__simple_printf("dserver_rpc_set_tracer failed internally: %d", ret);
				__simple_abort();
			}
			ret = errno_linux_to_bsd(-ret);
			if (ret == 0) {
				// the signal-based variant of PT_ATTACHEXC: the target is stopped,
				// and PT_CONTINUE resumes it
				tracee_add(pid);
				sys_kill(pid, SIGSTOP, 1);
			}
			cmd = "PT_ATTACH"; break;
		}
		case XNU_PT_DETACH:
		{
			// Tell the tracee to restore original application signal handlers.
			//linux_sigqueue(pid, SIGNAL_SIGEXC_TOGGLE, SIGRT_MAGIC_DISABLE_SIGEXC);

			//ret = 0; //LINUX_SYSCALL(__NR_ptrace, LINUX_PTRACE_DETACH, pid, addr, data);

			ret = dserver_rpc_ptrace_sigexc(pid, false);
			if (ret < 0) {
				__simple_printf("dserver_rpc_ptrace_sigexc failed internally: %d", ret);
				__simple_abort();
			}
			ret = errno_linux_to_bsd(-ret);

			// the caller stops being the target's tracer, and with it the
			// effective parent for wait purposes
			tracee_remove(pid);
			dserver_rpc_set_tracer(pid, 0);

			cmd = "PT_DETACH"; break;
		}
		case XNU_PT_SIGEXC:
		{
			__simple_kprintf("sigexc: self via ptrace\n");

			ret = dserver_rpc_ptrace_sigexc(getpid(), true);
			if (ret < 0) {
				__simple_printf("dserver_rpc_ptrace_sigexc failed internally: %d", ret);
				__simple_abort();
			}
			ret = errno_linux_to_bsd(-ret);

			// return ret;
			cmd = "PT_SIGEXC"; break;
		}
		case XNU_PT_CONTINUE:
		{
			// the signal it is to deliver as it goes on (data; 0: none), if it stopped for this tracer
			int32_t unused;
			dserver_rpc_ptrace_stop(pid, 2, data > 0 ? data : 0, &unused);
			ret = sys_kill(pid, SIGCONT, 1);

			/*
			int signal = 0;
			if (data != -1)
				signal = signum_bsd_to_linux(data);
			ret = LINUX_SYSCALL(__NR_ptrace, LINUX_PTRACE_CONT, pid, NULL, signal);
			
			if (ret < 0)
				ret = errno_linux_to_bsd(ret);
			*/
			
			// return ret;
			cmd = "PT_CONTINUE"; break;
		}
		case XNU_PT_THUPDATE:
		{
			// Convert thread_t to process ID
			int tid = -1;
			ret = dserver_rpc_tid_for_thread(addr, &tid);
			if (ret < 0) {
				__simple_printf("dserver_rpc_tid_for_thread failed internally: %d", ret);
				__simple_abort();
			} else if (ret > 0) {
				ret = errno_linux_to_bsd(-ret);
				return ret;
			}

			ret = dserver_rpc_ptrace_thupdate(tid, data);
			if (ret < 0) {
				__simple_printf("dserver_rpc_ptrace_thupdate failed internally: %d", ret);
				__simple_abort();
			}
			ret = errno_linux_to_bsd(-ret);

			// return ret;
			cmd = "PT_THUPDATE"; break;
		}
		case XNU_PT_DENY_ATTACH:
		{
			// Recorded by darlingserver, which refuses later attach
			// requests when the process's code signing policy enforces
			// it. The request itself succeeds; callers treat any other
			// result as a failure.
			ret = dserver_rpc_cs_deny_attach();
			if (ret < 0) {
				__simple_printf("dserver_rpc_cs_deny_attach failed internally: %d", ret);
				__simple_abort();
			}
			ret = 0;
			cmd = "PT_DENY_ATTACH"; break;
		}
	}

	if (cmd != NULL)
		__simple_kprintf("ptrace() req=%s, ret=%d\n", cmd, ret);
	else
		__simple_kprintf("ptrace() req=%d\n", request);

	return ret;
}
