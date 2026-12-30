#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setregid.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

long sys_setregid(int rgid, int egid)
{
	return __change_ids(change_ids_setregid, rgid, egid);
}
