#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setreuid.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

long sys_setreuid(int ruid, int euid)
{
	return __change_ids(change_ids_setreuid, ruid, euid);
}
