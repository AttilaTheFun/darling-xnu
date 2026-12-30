#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setuid.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

long sys_setuid(int uid)
{
	return __change_ids(change_ids_setuid, uid, -1);
}
