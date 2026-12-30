#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setgid.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

long sys_setgid(int gid)
{
	return __change_ids(change_ids_setgid, gid, -1);
}
