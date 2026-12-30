#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setegid.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

long sys_setegid(int egid)
{
	return __change_ids(change_ids_setegid, egid, -1);
}
