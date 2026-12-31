#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/statfs.h>

#include <stddef.h>
#include <sys/fcntl.h>
#include <sys/errno.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/helper/disk/disk_volume.h>
#include <darling/emulation/xnu_syscall/bsd/helper/mount/null_view.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#undef strlcpy

extern char *strtok_r(char *str, const char *delim, char **saveptr);
extern __SIZE_TYPE__ strlcpy(char* dst, const char* src, __SIZE_TYPE__ size);
extern __SIZE_TYPE__ strlen(const char* str);
extern int strncmp(const char* s1, const char* s2, __SIZE_TYPE__ len);

long sys_statfs(const char* path, struct bsd_statfs* buf)
{
	// the legacy structure (upstream Darling: every architecture has one, with the long fields of its own width)
	struct bsd_statfs64 wide;
	long ret = sys_statfs64(path, &wide);

	if (ret < 0)
		return ret;
	statfs_bsd64_to_bsd(&wide, buf);
	return 0;
}

// x86Sim: shared by statfs/fstatfs/getfsstat. /proc/self/mounts lists Linux paths (octal-escaped,
// e.g. "\040" for a space); Darling programs need them in the prefix view, as other syscalls see
// them ("/home" is "/Volumes/SystemRoot/home"). Before, f_mntonname was the Linux path, so the
// mount point did not exist for the caller: CFURL's NSURLVolumeURLKey failed, LaunchServices'
// FSNode could not get a volume identifier and lsd failed every registration with -43 (fnfErr).
void statfs_unescape_mount_path(char* s)
{
	char* d = s;
	while (*s)
	{
		if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7' && s[3] >= '0' && s[3] <= '7')
		{
			*d++ = (char) (((s[1] - '0') << 6) | ((s[2] - '0') << 3) | (s[3] - '0'));
			s += 4;
		}
		else
			*d++ = *s++;
	}
	*d = 0;
}

void statfs_mount_path_to_darling(const char* linux_path, char* out, unsigned long outsize)
{
	struct vchroot_unexpand_args ua;
	strlcpy(ua.path, linux_path, sizeof(ua.path));
	vchroot_unexpand(&ua);
	int len = strlen(ua.path);
	if (len > 1 && ua.path[len - 1] == '/') // "/" -> "/Volumes/SystemRoot/"
		ua.path[len - 1] = 0;
	strlcpy(out, ua.path, outsize);
}


// x86Sim: Darwin's mount sources are short BSD names ("/dev/disk3s5"); Linux's can be long device-mapper links
// ("/dev/mapper/luks-<uuid>", 53 characters). CacheDelete keeps a 32-byte BSD name and refused such a volume
// ("bsd_name_len (32) too short for ..."). A /dev/ source that is a symlink is reported as the device it names
// ("/dev/dm-0"), the kernel's own name for it.
void statfs_short_mntfrom(char* name, __SIZE_TYPE__ size)
{
	char target[256];
	long n;
	const char* base;

	if (strncmp(name, "/dev/", 5) != 0)
		return;
#ifdef __NR_readlink
	n = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, name, target, sizeof(target) - 1);
#else
	n = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, name, target, sizeof(target) - 1);
#endif
	if (n <= 0)
		return;
	target[n] = 0;
	base = target;
	for (const char* q = target; *q; q++)
		if (*q == '/')
			base = q + 1;
	if (*base == 0 || strlen(base) + 6 > size)
		return;
	strlcpy(name, "/dev/", size);
	strlcpy(name + 5, base, size - 5);
}


// x86Sim: the type name of a local disk file system as a Mac reports it. The iOS simulator only runs on APFS, and
// code checks: FileProvider's FPVolumeFPFSSupported() takes a volume only when f_fstypename is "apfs"
// ("Non-eligible device ...: non-apfs"), so fileproviderd had no volume for the device's data, every provider
// (On My iPhone, Photos, iCloud Drive) stayed disabled and a domain without a volume asserted ("FPDDomain must have
// a volume attached"). Linux's local block file systems, and the overlay Darling's prefix is, say "apfs".
void statfs_mac_fstypename(char* name, __SIZE_TYPE__ size)
{
	static const char* const disk_fs[] = { "btrfs", "ext4", "ext3", "ext2", "xfs", "f2fs", "zfs", "bcachefs",
		"jfs", "reiserfs", "overlay", NULL };
	for (int i = 0; disk_fs[i]; i++) {
		if (strncmp(name, disk_fs[i], size) == 0) {
			strlcpy(name, "apfs", size);
			return;
		}
	}
}

// x86Sim: btrfs subvolumes (and other st_dev changes) that are not mount points. A subvolume reached
// through its parent ("/srv/projects" under the "/" mount) has its own st_dev but no /proc/self/mounts
// line, so its files' fsid {st_dev,0} (stat, getattrlist ATTR_CMN_FSID) matched no getfsstat entry:
// CFURL's NSURLVolumeURLKey failed and lsd registered no apps (-43, as in FINDINGS "lsd registration
// -43"). Such a subvolume is reported as a volume of its own, mounted on its root: the topmost directory
// with the file's st_dev. statfs/fstatfs return it and getfsstat lists it (the prefix's subvolume, and
// every one statfs/fstatfs found in this process).
int statfs_subvol_root(const char* linux_path, unsigned long long dev, char* out, unsigned long outsize)
{
	char cur[1024];
	int len;

	if (strlcpy(cur, linux_path, sizeof(cur)) >= sizeof(cur) || cur[0] != '/')
		return -1;
	len = strlen(cur);
	while (len > 1 && cur[len - 1] == '/')
		cur[--len] = 0;

	while (len > 1)
	{
		struct linux_stat pst;
		char saved;
		int plen = len;

		while (plen > 0 && cur[plen - 1] != '/')
			plen--;
		if (plen > 1)
			plen--; // drop the '/' unless the parent is "/"
		saved = cur[plen];
		cur[plen] = 0;
		if (LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, cur, &pst, 0) != 0 || pst.st_dev != dev)
		{
			cur[plen] = saved;
			break;
		}
		len = plen;
	}
	strlcpy(out, cur, outsize);
	return 0;
}

#define STATFS_MAX_SUBVOLS 16
static char subvol_roots[STATFS_MAX_SUBVOLS][1024];
static unsigned long long subvol_devs[STATFS_MAX_SUBVOLS];
static int subvol_count; // entries [0, subvol_count) are complete

static void statfs_remember_subvol(const char* root, unsigned long long dev)
{
	int n = __atomic_load_n(&subvol_count, __ATOMIC_ACQUIRE);
	for (int i = 0; i < n; i++)
		if (subvol_devs[i] == dev)
			return;
	// Racing threads may both add the same root; getfsstat drops duplicate devs.
	n = __atomic_load_n(&subvol_count, __ATOMIC_ACQUIRE);
	if (n >= STATFS_MAX_SUBVOLS)
		return;
	strlcpy(subvol_roots[n], root, sizeof(subvol_roots[n]));
	subvol_devs[n] = dev;
	__atomic_compare_exchange_n(&subvol_count, &n, n + 1, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

// Index 0: the subvolume of the prefix root (the guest's "/"), always looked up, so a fresh process
// lists it without a statfs first. Then those statfs/fstatfs met. Returns -1 past the end.
int statfs_extra_root(int i, char* out, unsigned long outsize, unsigned long long* dev)
{
	if (i == 0)
	{
		struct vchroot_expand_args vc;
		struct linux_stat st;
		vc.flags = VCHROOT_FOLLOW;
		vc.dfd = get_perthread_wd();
		strcpy(vc.path, "/");
		if (vchroot_expand(&vc) < 0 || LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, vc.path, &st, 0) != 0
			|| statfs_subvol_root(vc.path, st.st_dev, out, outsize) != 0)
		{
			out[0] = 0;
			*dev = 0;
		}
		else
			*dev = st.st_dev;
		return 0;
	}
	i--;
	if (i >= __atomic_load_n(&subvol_count, __ATOMIC_ACQUIRE))
		return -1;
	strlcpy(out, subvol_roots[i], outsize);
	*dev = subvol_devs[i];
	return 0;
}

// The view that a downloaded app runs from at its first start (null_view.h): one volume for macOS, though Linux has two
// mounts there, the folder and the app in it. `on` is the first one's Linux path.
void statfs_fill_null_view(const char* on, const char* from, unsigned int owner, struct bsd_statfs64* buf)
{
	struct linux_stat st;

	statfs_mount_path_to_darling(on, buf->f_mntonname, sizeof(buf->f_mntonname));
	strlcpy(buf->f_fstypename, "nullfs", sizeof(buf->f_fstypename));
	strlcpy(buf->f_mntfromname, from, sizeof(buf->f_mntfromname));
	buf->f_flags = NULL_VIEW_FLAGS;
	buf->f_owner = owner;
	if (LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, on, &st, 0) == 0)
		buf->f_fsid = (unsigned int) st.st_dev;
}

// The volume of an attached disk image (disk_volume.h)
void statfs_fill_disk_volume(unsigned int flags, unsigned int owner, struct bsd_statfs64* buf)
{
	strlcpy(buf->f_fstypename, "hfs", sizeof(buf->f_fstypename));
	buf->f_flags = flags;
	buf->f_owner = owner;
}

// Fills mount point, fs type and source of the mount holding linux_path (a Linux path).
void statfs_fill_mount_info(const char* linux_path, unsigned long long dev, struct bsd_statfs64* buf)
{
	struct simple_readline_buf rbuf;
	char line[1024];
	char best[1024];
	int max_len = -1;
	int fd;
	struct null_view view;
	int in_view = 0, in_volume = 0;
	unsigned int volume_flags, volume_owner;

	buf->f_mntonname[0] = 0;
	buf->f_fstypename[0] = 0;
	buf->f_mntfromname[0] = 0;

	fd = sys_open("/proc/self/mounts", O_RDONLY, 0);
	if (fd < 0)
		return;

	__simple_readline_init(&rbuf);

	while (__simple_readline(fd, &rbuf, line, sizeof(line)))
	{
		char* saveptr;
		char* mntfrom = strtok_r(line, " ", &saveptr);
		char* mnton = mntfrom ? strtok_r(NULL, " ", &saveptr) : NULL;
		char* fstype = mnton ? strtok_r(NULL, " ", &saveptr) : NULL;
		int len;

		if (fstype == NULL)
			continue;
		statfs_unescape_mount_path(mnton);
		statfs_unescape_mount_path(mntfrom);

		// The mount point must be a whole-component prefix ("/home" holds "/home/x", not "/homework").
		len = strlen(mnton);
		if (len == 1 && mnton[0] == '/')
			len = 0;
		if (strncmp(mnton, linux_path, len) != 0 || (linux_path[len] != '/' && linux_path[len] != 0))
			continue;
		const char* from;
		if (null_view_is(mnton, fstype, mntfrom, saveptr ? saveptr : "", &view.owner, &from))
		{
			strlcpy(view.on, mnton, sizeof(view.on));
			strlcpy(view.from, from, sizeof(view.from));
			in_view = 1;
		}
		// Later lines win on equal length (mounts stacked on the same point).
		if (len < max_len)
			continue;

		max_len = len;
		strlcpy(best, mnton, sizeof(best));
		statfs_mount_path_to_darling(mnton, buf->f_mntonname, sizeof(buf->f_mntonname));
		strlcpy(buf->f_fstypename, fstype, sizeof(buf->f_fstypename));
		statfs_mac_fstypename(buf->f_fstypename, sizeof(buf->f_fstypename)); // x86Sim
		strlcpy(buf->f_mntfromname, mntfrom, sizeof(buf->f_mntfromname));
		statfs_short_mntfrom(buf->f_mntfromname, sizeof(buf->f_mntfromname)); // x86Sim
		in_volume = disk_volume_is(fstype, &volume_flags, &volume_owner);
	}

	close_internal(fd);

	if (in_view)
	{
		statfs_fill_null_view(view.on, view.from, view.owner, buf);
		return;
	}

	if (in_volume)
		statfs_fill_disk_volume(volume_flags, volume_owner, buf);

	// x86Sim: linux_path is on a file system the mount point is not (unmounted btrfs subvolume).
	if (dev != 0 && max_len >= 0)
	{
		struct linux_stat mst;
		char root[1024];
		if (LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, best, &mst, 0) == 0 && mst.st_dev != dev
			&& statfs_subvol_root(linux_path, dev, root, sizeof(root)) == 0)
		{
			statfs_remember_subvol(root, dev);
			statfs_mount_path_to_darling(root, buf->f_mntonname, sizeof(buf->f_mntonname));
		}
	}
}

long sys_statfs64(const char* path, struct bsd_statfs64* buf)
{
	int ret;
	struct linux_statfs64 lbuf;
	struct linux_stat lst;

	struct vchroot_expand_args vc;
	// x86Sim: statfs follows symlinks; resolve them in the prefix view, not Linux's.
	vc.flags = VCHROOT_FOLLOW;
	vc.dfd = get_perthread_wd();

	// x86Sim: statfs(NULL) is EFAULT on Darwin; strcpy from NULL killed the caller (the Files app opened by a
	// shareddocuments: URL statfs'es a path it never got)
	if (!path)
		return -EFAULT;
	strcpy(vc.path, path);
	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

#ifdef __NR_statfs64
	ret = LINUX_SYSCALL2(__NR_statfs64, vc.path, &lbuf);
#else
	ret = LINUX_SYSCALL2(__NR_statfs, vc.path, &lbuf);
#endif

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	statfs_linux_to_bsd64(&lbuf, buf);

	// x86Sim: f_fsid = { st_dev, 0 } as on Darwin, matching ATTR_CMN_FSID/ATTR_CMN_DEVID from
	// getattrlist (callers compare them, and pass the fsid to fsgetpath/openbyid_np).
	if (LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, vc.path, &lst, 0) == 0)
		buf->f_fsid = (unsigned int) lst.st_dev;
	else
		lst.st_dev = 0;

	statfs_fill_mount_info(vc.path, lst.st_dev, buf);
	return 0;
}
