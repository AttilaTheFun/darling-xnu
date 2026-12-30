#include <darling/emulation/xnu_syscall/bsd/impl/network/listen.h>
#include <darling/emulation/other/mach/foreign_hook.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/peercred.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockuser.h>

void __attribute__((weak)) __attribute__((visibility("default"))) __darling_kqueue_register_listen(int fd)
{
	FOREIGN_HOOK(void (*)(int), foreign, "__darling_sim_kqueue_register_listen");
	if (foreign)
		foreign(fd);
}

long sys_listen(int fd, int backlog)
{
	int ret;
	const int is_unix = peercred_is_unix(fd) == 1;
	struct peercred_noted noted;

	if (is_unix)
		peercred_note(&noted, 1, sockuser_listens(fd));

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_LISTEN,
			((long[6]) { fd, backlog }));
#else
	ret = LINUX_SYSCALL(__NR_listen, fd, backlog);
#endif

	if (is_unix)
		peercred_noted(&noted);

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
		__darling_kqueue_register_listen(fd);

	return ret;
}
