#include <darling/emulation/xnu_syscall/bsd/impl/mount/fmount.h>

#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fdpath.h>
#include <darling/emulation/xnu_syscall/bsd/helper/mount/null_view.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>

extern int strcmp(const char* a, const char* b);
extern __SIZE_TYPE__ strlcpy(char* dst, const char* src, __SIZE_TYPE__ size);
extern __SIZE_TYPE__ strlen(const char* s);

#define BSD_MNT_RDONLY          0x00000001
#define BSD_MNT_UNION           0x00000020
#define BSD_MNT_ROOTFS          0x00004000
#define BSD_MNT_UPDATE          0x00010000
#define BSD_MNT_IMGSRC_BY_INDEX 0x20000000

#ifndef __NR_openat2
#define __NR_openat2 437
#endif

// The one file system that can be mounted here is nullfs, a view of a folder: macOS runs a downloaded app from one at its
// first start. macOS gives it to programs with the entitlement com.apple.private.nullfs_allow; whether the caller has it
// is for the loader to say, which knows its signature, before this is called. What else is refused, and whom that binds:
// null_view.h.
long sys_fmount(const char* type, int fd, int flags, const void* data)
{
	// (what nullfs takes: 8 bytes of flags, which only ask for more than is given here, then the path)
	const char* from = (const char*) data + 8;
	struct { unsigned long long flags, mode, resolve; } how =
		{ 02000000 /* close on exec */, 0, 6 /* no links, those of /proc neither */ };
	struct vchroot_expand_args vc;
	char real[1024];
	int source;
	long ret;

	if (type == NULL || data == NULL)
		return -EFAULT;
	if (flags & (BSD_MNT_IMGSRC_BY_INDEX | BSD_MNT_ROOTFS | BSD_MNT_UPDATE))
		return -ENOTSUP;
	if (flags & BSD_MNT_UNION)
		return -EPERM;
	if (strcmp(type, "nullfs") != 0)
		return -ENODEV;
	if (from[0] != '/')
		return -EINVAL;
	if (strlcpy(vc.path, from, sizeof(real)) >= sizeof(real))
		return -ENAMETOOLONG;

	vc.flags = 0;
	vc.dfd = LINUX_AT_FDCWD;
	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	source = LINUX_SYSCALL(__NR_openat2, LINUX_AT_FDCWD, vc.path, &how, sizeof(how));
	if (source < 0)
		return errno_linux_to_bsd(source);

	// (a link on the way, which expanding the path has followed, shows in the name of what was opened)
	ret = fdpath(source, real, sizeof(real));
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else if (strcmp(real, from) != 0)
		ret = -ELOOP;
	else
	{
		ret = null_view_make(source, from, fd, (unsigned int) sys_geteuid());
		if (ret < 0)
			ret = errno_linux_to_bsd(ret);
	}
	close_internal(source);
	return ret;
}
