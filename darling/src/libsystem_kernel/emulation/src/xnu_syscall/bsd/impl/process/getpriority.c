#include <darling/emulation/xnu_syscall/bsd/impl/process/getpriority.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpid.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/qos_nice.h>

int sys_getpriority(int which, id_t who) {
	int ret;

	// (the user's nice value, not what the calling thread's QoS makes of it)
	if (which == PRIO_PROCESS && (who == 0 || who == sys_getpid()))
		return qos_nice_get_user();
	if (which == PRIO_DARWIN_THREAD || which == PRIO_DARWIN_PROCESS)
		return 0;

	ret = LINUX_SYSCALL(__NR_getpriority, which, who);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	// (Linux's system call answers 20 - nice, so that no value looks like an error)
	return 20 - ret;
}
