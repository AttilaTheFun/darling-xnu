#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setegid.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

#include <darlingserver/rpc.h>

long sys_setegid(int egid)
{
	int32_t now = -1, uid_kept = -1, real_kept = -1;
	__getuidgid(NULL, &now);
	__getrealids(&uid_kept, &real_kept);
	int32_t real = real_kept != -1 ? real_kept : now;
	long ret = __setuidgid(-1, egid);
	if (ret == 0) {
		__setrealids(uid_kept, real != egid ? real : -1);
	}
	return ret;
}
