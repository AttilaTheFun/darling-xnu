#include <darling/emulation/xnu_syscall/bsd/helper/disk/disk_device.h>

#include <stddef.h>
#include <stdint.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/impl/ioctl/ioctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

extern int strncmp(const char* a, const char* b, __SIZE_TYPE__ n);
extern __SIZE_TYPE__ strlcpy(char* dst, const char* src, __SIZE_TYPE__ size);
extern __SIZE_TYPE__ strlcat(char* dst, const char* src, __SIZE_TYPE__ size);

#define LINUX_F_GETFL 3
#ifndef LINUX_O_NOATIME
#	define LINUX_O_NOATIME 01000000
#endif

#define DISK_MAJOR 1

static bool stamp_of(const struct linux_stat* file, unsigned int* stamp)
{
	*stamp = (unsigned int) file->st_mtime_nsec - DISK_STAMP;
	return (file->st_mode & 0170000) == 0100000 /* S_IFREG */ && file->st_mtime == DISK_STAMP && *stamp < 0x100000;
}

bool disk_device_stat(const struct linux_stat* file, unsigned int* mode, int* rdev)
{
	unsigned int stamp;
	if (!stamp_of(file, &stamp))
		return false;
	// (and whether it is ejected: iokitd, the disk's driver, sees its own files as disks too, and looks for that)
	*mode = (stamp & 8 ? 0020000 /* S_IFCHR */ : 0060000 /* S_IFBLK */) | (file->st_mode & (0777 | DISK_EJECTED));
	*rdev = DISK_MAJOR << 24 | stamp >> 4;
	return true;
}

// (both devices have one file of blocks: the character device's descriptor is told by a flag that means nothing here)
void disk_device_stat_fd(int fd, struct linux_stat* file)
{
	unsigned int stamp;
	if (stamp_of(file, &stamp) && (LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFL, 0) & LINUX_O_NOATIME))
		file->st_mtime_nsec |= 8;
}

bool disk_device_open(const char* path, int linux_flags, long* result)
{
	struct linux_stat node;
	unsigned int stamp;
	struct vchroot_expand_args blocks;

	if (strncmp(path, "/dev/", 5) != 0)
		return false;
	bool raw = path[5] == 'r';
	const char* name = path + 5 + raw;
	if (strncmp(name, "disk", 4) != 0)
		return false;

	// (by the device's own file, which says who may)
	long fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path, LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (fd == -2 /* ENOENT */)
		return false;
	if (fd < 0)
	{
		*result = errno_linux_to_bsd(fd);
		return true;
	}
	long ret = LINUX_SYSCALL(__NR_fstat, fd, &node);
	close_internal(fd);
	if (ret < 0 || !stamp_of(&node, &stamp))
		return false;

	// (nothing is written to a disk here: as a Mac answers for a medium that is only to read)
	if (linux_flags & (LINUX_O_WRONLY | LINUX_O_RDWR))
	{
		*result = -EACCES;
		return true;
	}
	blocks.flags = 0;
	blocks.dfd = LINUX_AT_FDCWD;
	strlcpy(blocks.path, DISK_FILES, sizeof(blocks.path));
	if (strlcat(blocks.path, name, sizeof(DISK_FILES) + 32) >= sizeof(DISK_FILES) + 32 || vchroot_expand(&blocks) < 0)
	{
		*result = -ENXIO;
		return true;
	}
	fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, blocks.path, LINUX_O_RDONLY | LINUX_O_NOFOLLOW | (linux_flags & LINUX_O_CLOEXEC) | (raw ? LINUX_O_NOATIME : 0), 0);
	*result = fd == -2 /* ENOENT */ ? -ENXIO : fd < 0 ? errno_linux_to_bsd(fd) : fd;
	return true;
}

int disk_device_ioctl(int fd, unsigned int command, void* argument, int* result)
{
	enum { NOTHING = 0x20006400, READ_32 = 0x40046400, READ_64 = 0x40086400 }; // _IO('d', 0), _IOR('d', 0, uint32_t), _IOR('d', 0, uint64_t)
	struct linux_stat file;
	unsigned int stamp;
	uint64_t value;

	if ((command >> 8 & 0xff) != 'd' || LINUX_SYSCALL(__NR_fstat, fd, &file) < 0 || !stamp_of(&file, &stamp))
		return IOCTL_PASS;
	const unsigned int shift = 9 + (stamp & 7);
	*result = 0;
	switch (command)
	{
	case NOTHING | 21: // DKIOCEJECT: a mark for the disk's driver (iokitd), which takes the disk away
	{
		long ret = LINUX_SYSCALL(__NR_fchmod, fd, (file.st_mode & 0777) | DISK_EJECTED);
		*result = ret < 0 ? errno_linux_to_bsd(ret) : 0;
		return IOCTL_HANDLED;
	}
	case NOTHING | 22: // DKIOCSYNCHRONIZECACHE
		return IOCTL_HANDLED;
	case READ_32 | 23: // DKIOCISFORMATTED
		value = 1;
		break;
	case READ_32 | 24: // DKIOCGETBLOCKSIZE
	case READ_32 | 77: // DKIOCGETPHYSICALBLOCKSIZE
		value = 1u << shift;
		break;
	case READ_32 | 25: // DKIOCGETBLOCKCOUNT32
	case READ_64 | 25: // DKIOCGETBLOCKCOUNT
		value = (uint64_t) file.st_size >> shift;
		break;
	case READ_32 | 29: // DKIOCISWRITABLE
	case READ_32 | 76: // DKIOCGETFEATURES
	case READ_64 | 73: // DKIOCGETBASE
		value = 0;
		break;
	case READ_64 | 64: // DKIOCGETMAXBLOCKCOUNTREAD
	case READ_64 | 65: // DKIOCGETMAXBLOCKCOUNTWRITE
		value = 2097152 >> shift;
		break;
	case READ_64 | 70: // DKIOCGETMAXBYTECOUNTREAD
	case READ_64 | 71: // DKIOCGETMAXBYTECOUNTWRITE
		value = 2097152;
		break;
	default:
		*result = -ENOTTY;
		return IOCTL_HANDLED;
	}
	if (!argument)
		*result = -EFAULT;
	else if (command & 0x00040000)
		*(uint32_t*) argument = (uint32_t) value;
	else
		*(uint64_t*) argument = value;
	return IOCTL_HANDLED;
}
