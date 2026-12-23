#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_ctl.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/qos_nice.h>

#include <stdint.h>

#define BSDTHREAD_CTL_SET_SELF  0x100
#define WORKQ_SET_SELF_QOS_FLAG 0x1

long sys_bsdthread_ctl(long command, void* arg1, void* arg2, void* arg3) {
	// (the priority, the voucher and which of the thread's properties to set)
	if (command == BSDTHREAD_CTL_SET_SELF && ((uintptr_t) arg3 & WORKQ_SET_SELF_QOS_FLAG))
		qos_nice_priority((uintptr_t) arg1);
	return 0;
};
