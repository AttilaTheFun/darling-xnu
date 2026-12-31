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
#include <darling/emulation/xnu_syscall/bsd/helper/disk/disk_device.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getegid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgid.h>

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
	// x86Sim: was left uninitialized (stack garbage in getattrlist's ATTR_CMN_CRTIME/ADDEDTIME); Linux
	// stat has no birth time, so use the earlier of mtime and ctime
	if (lstat->st_mtime < lstat->st_ctime || (lstat->st_mtime == lstat->st_ctime && lstat->st_mtime_nsec < lstat->st_ctime_nsec))
		stat->st_birthtimespec = stat->st_mtimespec;
	else
		stat->st_birthtimespec = stat->st_ctimespec;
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
void stat_set_flags64(darling_stat64_t* stat, unsigned int flags)
{
	stat->st_flags = flags;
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
