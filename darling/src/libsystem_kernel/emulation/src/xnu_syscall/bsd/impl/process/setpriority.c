#include <darling/emulation/xnu_syscall/bsd/impl/process/setpriority.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpid.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/qos_nice.h>

void x86sim_jetsam_darwin_bg(int pid, int prio); // x86Sim RAM 2: process/memorystatus.c (jetsam.py)
void x86sim_jetsam_darwin_role(int pid, int role);

int sys_setpriority(int which, int who, int prio) {
	// x86Sim: PRIO_DARWIN_THREAD (3) and PRIO_DARWIN_PROCESS (4) (with PRIO_DARWIN_BG, PRIO_DARWIN_NONUI, ...) are
	// Darwin's background policies, which Linux rejects with EINVAL (RunningBoard logged "Error 22 setting priority to
	// PRIO_DARWIN_BG" for every process it backgrounds). Accepted, with effect only on the calling thread or process.
	// RAM 2: a process's PRIO_DARWIN_BG state is recorded for jetsam.py (background apps).
	if (which == 4)
		x86sim_jetsam_darwin_bg(who, prio);
	if (which == 6 /* PRIO_DARWIN_ROLE */)
	{
		x86sim_jetsam_darwin_role(who, prio);
		return 0;  // (Linux rejected it with EINVAL)
	}
	if (which == PRIO_DARWIN_THREAD && who == 0)
		qos_nice_thread(prio == PRIO_DARWIN_BG ? QOS_NICE_BACKGROUND : QOS_NICE_LEGACY);
	if (which == PRIO_DARWIN_PROCESS && (who == 0 || who == sys_getpid()))
		qos_nice_process_bg(prio == PRIO_DARWIN_BG);
	if (which == PRIO_DARWIN_THREAD || which == PRIO_DARWIN_PROCESS)
		return 0;
	if (which == PRIO_PROCESS && (who == 0 || who == sys_getpid()))
		return qos_nice_set_user(prio);
	return LINUX_SYSCALL(__NR_setpriority, which, who, prio);

	// TODO: Errors
}
