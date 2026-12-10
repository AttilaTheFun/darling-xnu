#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setgid.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

#include <darlingserver/rpc.h>

long sys_setgid(int gid)
{
	long ret = __setuidgid(-1, gid);
	if (ret == 0) {
		int32_t uid_kept = -1;
		__getrealids(&uid_kept, NULL);
		__setrealids(uid_kept, -1);
	}
	return ret;
}
