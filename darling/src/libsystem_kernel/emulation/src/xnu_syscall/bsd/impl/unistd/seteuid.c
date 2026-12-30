#include <darling/emulation/xnu_syscall/bsd/impl/unistd/seteuid.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

long sys_seteuid(int euid)
{
	return __change_ids(change_ids_seteuid, euid, -1);
}
