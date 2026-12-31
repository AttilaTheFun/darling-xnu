// This is needed so stat is not stat64
// On ARM64, only 64-bit inodes are available, so this is not needed/allowed
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif

// NOTE: in this case, platform-include/sys/stat.h is used
#include <sys/stat.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/conversion/stat/dev.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/helper/disk/disk_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getegid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgid.h>

// Linux' struct statx, the same on every architecture
struct linux_statx_time { long long seconds; unsigned int nanoseconds; int unused; };
struct linux_statx
{
	unsigned int mask, blksize;
	unsigned long long attributes;
	unsigned int nlink, uid, gid;
	unsigned short mode, unused;
	unsigned long long ino, size, blocks, attributes_mask;
	struct linux_statx_time atime, btime, ctime, mtime;
	unsigned int rdev_major, rdev_minor, dev_major, dev_minor;
	unsigned long long more[14];
};
_Static_assert(sizeof(struct linux_statx) == 256, "struct statx");
enum { STATX_BASIC_STATS = 0x7ff, STATX_BTIME = 0x800 };

// (as Linux' newfstatat writes a device's number)
static unsigned long long encoded_device(unsigned int major, unsigned int minor)
{
	return (minor & 0xff) | (major << 8) | ((unsigned long long) (minor & ~0xffu) << 12);
}

long linux_stat_at(int dfd, const char* path, int linux_flags, struct linux_stat* lstat)
{
	struct linux_statx about;
	// (with no path, Linux takes AT_FDCWD for the current folder; for fstat it is a bad descriptor like any below 0)
	if (dfd < 0 && (linux_flags & LINUX_AT_EMPTY_PATH))
		return -9; // EBADF
	long ret = LINUX_SYSCALL(__NR_statx, dfd, path, linux_flags, STATX_BASIC_STATS | STATX_BTIME, &about);
	if (ret < 0)
		return ret;
	__builtin_memset(lstat, 0, sizeof(*lstat));
	lstat->st_dev = encoded_device(about.dev_major, about.dev_minor);
	lstat->st_ino = about.ino;
	lstat->st_mode = about.mode;
	lstat->st_nlink = about.nlink;
	lstat->st_uid = about.uid;
	lstat->st_gid = about.gid;
	lstat->st_rdev = encoded_device(about.rdev_major, about.rdev_minor);
	lstat->st_size = about.size;
	lstat->st_blksize = about.blksize;
	lstat->st_blocks = about.blocks;
	lstat->st_atime = about.atime.seconds;
	lstat->st_atime_nsec = about.atime.nanoseconds;
	lstat->st_mtime = about.mtime.seconds;
	lstat->st_mtime_nsec = about.mtime.nanoseconds;
	lstat->st_ctime = about.ctime.seconds;
	lstat->st_ctime_nsec = about.ctime.nanoseconds;
	const struct linux_statx_time* birth = &about.btime;
	if (!(about.mask & STATX_BTIME))
		birth = about.mtime.seconds < about.ctime.seconds || (about.mtime.seconds == about.ctime.seconds && about.mtime.nanoseconds < about.ctime.nanoseconds) ? &about.mtime : &about.ctime;
	lstat->birth_seconds = birth->seconds;
	lstat->birth_nanoseconds = birth->nanoseconds;
	return 0;
}

#ifndef LINUX_O_PATH
#	define LINUX_O_PATH 010000000
#endif

static long store(const char* lpath, int nofollow, const void* value, unsigned long size)
{
	if (size == 0)
		return LINUX_SYSCALL(nofollow ? __NR_lremovexattr : __NR_removexattr, lpath, X86SIM_BSDFLAGS_XATTR);
	return LINUX_SYSCALL(nofollow ? __NR_lsetxattr : __NR_setxattr, lpath, X86SIM_BSDFLAGS_XATTR, value, size, 0);
}

long x86sim_bsdflags_store(const char* lpath, int nofollow, const void* value, unsigned long size)
{
	long ret = store(lpath, nofollow, value, size);
	if (ret != -13 /* EACCES */)
		return ret;
	// (for Linux an attribute is written as the file is. Its owner may on a Mac, so for its owner it is written as root: to the very
	// file that was found to be theirs, by its descriptor. Calls about files are made as the user, applehost's bsd())
	int file = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, lpath, LINUX_O_PATH | LINUX_O_CLOEXEC | (nofollow ? LINUX_O_NOFOLLOW : 0), 0);
	if (file < 0)
		return ret;
	struct linux_stat about;
	char path[32];
	long user = LINUX_SYSCALL(__NR_setfsuid, -1); // (this one changes nothing and says who it is)
	if (user != 0 && linux_stat_at(file, "", LINUX_AT_EMPTY_PATH, &about) == 0 && about.st_uid == user)
	{
		LINUX_SYSCALL(__NR_setfsuid, 0);
		ret = store(x86sim_fd_path(file, path), 0, value, size);
		LINUX_SYSCALL(__NR_setfsuid, user);
	}
	LINUX_SYSCALL(__NR_close, file);
	return ret;
}

void stat_birth_follows(const char* lpath, int nofollow, long long seconds, long nanoseconds)
{
	struct x86sim_bsdflags kept = x86sim_bsdflags_kept(lpath, nofollow);
	if (!kept.has_birth)
	{
		struct linux_stat file;
		if (linux_stat_at(LINUX_AT_FDCWD, lpath, nofollow ? LINUX_AT_SYMLINK_NOFOLLOW : 0, &file) < 0)
			return;
		kept.birth_seconds = file.birth_seconds;
		kept.birth_nanoseconds = file.birth_nanoseconds;
	}
	if (seconds < kept.birth_seconds || (seconds == kept.birth_seconds && nanoseconds < (long) kept.birth_nanoseconds))
		x86sim_birth_set(lpath, nofollow, seconds, nanoseconds);
}

void stat_birth_copy(int from, int to)
{
	char of[32], path[32];
	struct x86sim_bsdflags kept = x86sim_bsdflags_kept(x86sim_fd_path(from, of), 0);
	struct linux_stat file;
	if (!kept.has_birth)
	{
		if (linux_stat_at(from, "", LINUX_AT_EMPTY_PATH, &file) < 0)
			return;
		kept.birth_seconds = file.birth_seconds;
		kept.birth_nanoseconds = file.birth_nanoseconds;
	}
	x86sim_birth_set(x86sim_fd_path(to, path), 0, kept.birth_seconds, kept.birth_nanoseconds);
}

#define AT_HANDLE_FID 0x200 // Linux 6.5; 6.6 for an overlay (before: no handle, and the inode's number as it is)
enum { FILEID_INO32_GEN = 1, OVL_FILEID_V1 = 0xf8 };

// Linux's struct file_handle, with room for the largest one
struct unique_file_handle
{
	unsigned int handle_bytes;
	int handle_type;
	unsigned int handle[32]; // MAX_HANDLE_SZ (128 bytes)
};

void stat_unique_file_id(int dfd, const char* path, int linux_flags, struct linux_stat* lstat)
{
	if (!S_ISREG(lstat->st_mode) || lstat->st_ino > 0xffffffffull)
		return;

	struct unique_file_handle handle;
	int mount_id;
	handle.handle_bytes = sizeof(handle.handle);
	// (name_to_handle_at doesn't follow a symbolic link unless told to, the opposite of newfstatat. AT_HANDLE_FID: only to
	// tell files apart, never to open one: an overlay, which the Mac's root is, makes no other kind)
	int flags = AT_HANDLE_FID | (linux_flags & LINUX_AT_EMPTY_PATH) | ((linux_flags & LINUX_AT_SYMLINK_NOFOLLOW) ? 0 : LINUX_AT_SYMLINK_FOLLOW);
	if (LINUX_SYSCALL(__NR_name_to_handle_at, dfd, path, &handle, &mount_id, flags) < 0)
		return;
	const unsigned int* ino_and_generation;
	if (handle.handle_type == FILEID_INO32_GEN && handle.handle_bytes == 8)
		ino_and_generation = handle.handle; // ext4's own
	// an overlay's, around its layer's: 3 bytes of padding, its header (version, magic, length, flags, the layer's
	// handle's type, the layer's UUID: 21 bytes), then the layer's handle
	else if (handle.handle_type == OVL_FILEID_V1 && handle.handle_bytes == 32 && ((const unsigned char*) handle.handle)[7] == FILEID_INO32_GEN)
		ino_and_generation = handle.handle + 6;
	else
		return;
	if (ino_and_generation[0] != (unsigned int) lstat->st_ino)
		return;
	lstat->st_ino |= (unsigned long long) (ino_and_generation[1] & 0x1fffff) << 32;
}

// (see __files_have_owners)
static void stat_owner(const struct linux_stat* lstat, uid_t* uid, gid_t* gid)
{
	if (__files_have_owners())
	{
		*uid = lstat->st_uid;
		*gid = lstat->st_gid;
	}
	else
	{
		*uid = sys_geteuid();
		*gid = sys_getegid();
		// (what a service makes belongs to Linux' root, whichever user it runs as: its own files, to itself. But root is
		// told whose a person's files are: diskarbitrationd mounts on a folder for its owner only)
		if (*uid == 0 && lstat->st_uid != 0)
		{
			*uid = lstat->st_uid;
			*gid = lstat->st_gid;
		}
	}
}

void stat_linux_to_bsd(const struct linux_stat* lstat, struct stat* stat)
{
	stat->st_dev = lstat->st_dev;
	stat->st_mode = lstat->st_mode;
	stat->st_nlink = lstat->st_nlink;
	stat->st_ino = lstat->st_ino;
	stat_owner(lstat, &stat->st_uid, &stat->st_gid);
	if (S_ISCHR(lstat->st_mode) || S_ISBLK(lstat->st_mode))
		stat->st_rdev = dev_linux_to_bsd(lstat->st_rdev);
	else
		stat->st_rdev = lstat->st_rdev;
	stat->st_size = lstat->st_size;
	unsigned int mode;
	int rdev;
	if (disk_device_stat(lstat, &mode, &rdev))
	{
		stat->st_mode = mode;
		stat->st_rdev = rdev;
		stat->st_size = 0;
	}
	stat->st_blksize = lstat->st_blksize;
	stat->st_blocks = lstat->st_blocks;
	stat->st_atimespec.tv_sec = lstat->st_atime;
	stat->st_atimespec.tv_nsec = lstat->st_atime_nsec;
	stat->st_mtimespec.tv_sec = lstat->st_mtime;
	stat->st_mtimespec.tv_nsec = lstat->st_mtime_nsec;
	stat->st_ctimespec.tv_sec = lstat->st_ctime;
	stat->st_ctimespec.tv_nsec = lstat->st_ctime_nsec;
	stat->st_flags = 0;
}

void stat_linux_to_bsd64(const struct linux_stat* lstat, darling_stat64_t* stat)
{
	stat->st_dev = lstat->st_dev;
	stat->st_mode = lstat->st_mode;
	stat->st_nlink = lstat->st_nlink;
	stat->st_ino = lstat->st_ino;
	stat_owner(lstat, &stat->st_uid, &stat->st_gid);
	if (S_ISCHR(lstat->st_mode) || S_ISBLK(lstat->st_mode))
		stat->st_rdev = dev_linux_to_bsd(lstat->st_rdev);
	else
		stat->st_rdev = lstat->st_rdev;
	stat->st_size = lstat->st_size;
	unsigned int mode;
	int rdev;
	if (disk_device_stat(lstat, &mode, &rdev))
	{
		stat->st_mode = mode;
		stat->st_rdev = rdev;
		stat->st_size = 0;
	}
	stat->st_blksize = lstat->st_blksize;
	stat->st_blocks = lstat->st_blocks;
	stat->st_atimespec.tv_sec = lstat->st_atime;
	stat->st_atimespec.tv_nsec = lstat->st_atime_nsec;
	stat->st_mtimespec.tv_sec = lstat->st_mtime;
	stat->st_mtimespec.tv_nsec = lstat->st_mtime_nsec;
	stat->st_ctimespec.tv_sec = lstat->st_ctime;
	stat->st_ctimespec.tv_nsec = lstat->st_ctime_nsec;
	stat->st_birthtimespec.tv_sec = lstat->birth_seconds;
	stat->st_birthtimespec.tv_nsec = lstat->birth_nanoseconds;
	stat->st_flags = 0;
}

// x86Sim: Linux ST_* mount flags to BSD MNT_* (they were copied unconverted: Linux's ST_VALID read as MNT_UNION,
// ST_RELATIME as MNT_LOCAL, and MNT_LOCAL was missing elsewhere; dirhelper (confstr/_dirhelper_relative) refuses
// non-local volumes with ENODEV, so chronod could not create its widget archive directories)
static unsigned int statfs_flags_linux_to_bsd(unsigned long lflags, long ftype)
{
	unsigned int f = 0;
	if (lflags & 0x0001) f |= 0x00000001; // ST_RDONLY -> MNT_RDONLY
	if (lflags & 0x0002) f |= 0x00000008; // ST_NOSUID -> MNT_NOSUID
	if (lflags & 0x0004) f |= 0x00000010; // ST_NODEV -> MNT_NODEV
	if (lflags & 0x0008) f |= 0x00000004; // ST_NOEXEC -> MNT_NOEXEC
	if (lflags & 0x0010) f |= 0x00000002; // ST_SYNCHRONOUS -> MNT_SYNCHRONOUS
	if (lflags & 0x0400) f |= 0x10000000; // ST_NOATIME -> MNT_NOATIME
	// local unless NFS (0x6969), SMB/CIFS (0x517b, 0xff534d42, 0xfe534d42) or FUSE (0x65735546)
	if (ftype != 0x6969 && ftype != 0x517b && ftype != (long)0xff534d42 && ftype != (long)0xfe534d42 && ftype != 0x65735546)
		f |= 0x00001000; // MNT_LOCAL
	f |= 0x00008000; // MNT_DOVOLFS (volfs-style lookups; getattrlist reports PATH_FROM_ID)
	return f;
}

void statfs_linux_to_bsd64(const struct linux_statfs64* lstat, struct bsd_statfs64* stat)
{
	__builtin_memset(stat, 0, sizeof(*stat));
	stat->f_type = lstat->f_type;
	stat->f_bsize = lstat->f_bsize;
	stat->f_iosize = lstat->f_bsize;
	stat->f_blocks = lstat->f_blocks;
	stat->f_bfree = lstat->f_bfree;
	stat->f_bavail = lstat->f_bavail;
	stat->f_files = lstat->f_files;
	stat->f_ffree = lstat->f_ffree;
	stat->f_fsid = lstat->f_fsid;
	stat->f_flags = statfs_flags_linux_to_bsd(lstat->f_flags, lstat->f_type);
}

// x86Sim: see common.h
void stat_set_bsdflags64(darling_stat64_t* stat, const struct x86sim_bsdflags* kept)
{
	stat->st_flags = kept->flags;
	if (!kept->has_birth)
		return;
	stat->st_birthtimespec.tv_sec = kept->birth_seconds;
	stat->st_birthtimespec.tv_nsec = kept->birth_nanoseconds;
}

// A count that doesn't fit the legacy structure's 32-bit long fields.
//
// QUIRK: macOS reports f_files of 0x7fffffffffffffff (APFS) as -1 (all bits set) in the 32-bit statfs without
// 64-bit inodes. It is not documented how other values above 32 bits are reduced; they are clamped to the same
// all-ones value rather than truncated, so a large volume is never reported as a small one (conservative choice,
// inference only for the range between 2^32 and 2^63).
// Evidence: black-box observation on macOS 10.14.4 i386 (tier 2).
// Test: tests/statfs-legacy-abi.c (check_count_clamp)
static long statfs_legacy_count(unsigned long long value)
{
	if (sizeof(long) == 4 && value > 0xffffffffULL)
		return (long) 0xffffffffUL;
	return (long) value;
}

void statfs_bsd64_to_bsd(const struct bsd_statfs64* wide, struct bsd_statfs* stat)
{
	// f_otype, f_oflags, f_reserved1 and the other fields without a value are 0, as on macOS
	__builtin_memset(stat, 0, sizeof(*stat));
	stat->f_bsize = statfs_legacy_count(wide->f_bsize);
	stat->f_iosize = statfs_legacy_count((unsigned int) wide->f_iosize);
	stat->f_blocks = statfs_legacy_count(wide->f_blocks);
	stat->f_bfree = statfs_legacy_count(wide->f_bfree);
	stat->f_bavail = statfs_legacy_count(wide->f_bavail);
	stat->f_files = statfs_legacy_count(wide->f_files);
	stat->f_ffree = statfs_legacy_count(wide->f_ffree);
	stat->f_fsid = wide->f_fsid;
	stat->f_owner = wide->f_owner;
	stat->f_type = (short) wide->f_type;
	stat->f_flags = (long) wide->f_flags;
	// the names are cut to the legacy field sizes (MFSNAMELEN, MNAMELEN)
	__builtin_memcpy(stat->f_fstypename, wide->f_fstypename, sizeof(stat->f_fstypename) - 1);
	__builtin_memcpy(stat->f_mntonname, wide->f_mntonname, sizeof(stat->f_mntonname) - 1);
	__builtin_memcpy(stat->f_mntfromname, wide->f_mntfromname, sizeof(stat->f_mntfromname) - 1);
}
