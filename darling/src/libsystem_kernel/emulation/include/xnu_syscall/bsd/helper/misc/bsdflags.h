#ifndef X86SIM_BSDFLAGS_H
#define X86SIM_BSDFLAGS_H
// x86Sim: BSD file flags (chflags: UF_TRACKED, UF_HIDDEN, ...) kept in the Linux extended attribute
// "user.x86sim.bsdflags" (a little-endian u32; absent = 0), and reported as st_flags by stat and ATTR_CMN_FLAGS by
// getattrlist. Linux has no such flags (its FS_IOC_SETFLAGS ones are different and mostly need root). Darling's
// chflags/fchflags failed with ENOTSUP, and APFS's FSIOC_CAS_BSDFLAGS fsctl was missing: FileProvider's libfssync
// sets UF_TRACKED on every item of the On My iPhone storage and trapped ("call to block failed with -1"), so Files
// could open no document. Nothing acts on a flag (UF_IMMUTABLE doesn't stop writes); they are bookkeeping, as on a
// file system that stores but doesn't enforce them. Symlinks can't have user xattrs on Linux: their flags are 0.
// The attribute is hidden from listxattr (xattr_utils.h).
// Beside them, in the same attribute, so that stat needs no call more: when the file was born, where that was set (setattrlist's
// ATTR_CMN_CRTIME, a modification time before the birth, a clone). Linux lets nobody set its own. The attribute is then 16 bytes: the
// flags, the nanoseconds (4 each), the seconds.
#include <stdint.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#define X86SIM_BSDFLAGS_XATTR "user.x86sim.bsdflags"

// Linux path of fd (works for O_PATH descriptors too), in buf (>= 32 bytes)
static inline const char* x86sim_fd_path(int fd, char* buf)
{
	__simple_sprintf(buf, "/proc/self/fd/%d", fd);
	return buf;
}

struct x86sim_bsdflags { uint32_t flags, birth_nanoseconds; int64_t birth_seconds; int has_birth; };
#define X86SIM_BSDFLAGS_SIZE 16 // (of the attribute with a birth time)

static inline struct x86sim_bsdflags x86sim_bsdflags_kept(const char* lpath, int nofollow)
{
	struct x86sim_bsdflags kept = { 0 };
	long r = LINUX_SYSCALL(nofollow ? __NR_lgetxattr : __NR_getxattr, lpath, X86SIM_BSDFLAGS_XATTR, &kept, X86SIM_BSDFLAGS_SIZE);
	if (r == X86SIM_BSDFLAGS_SIZE && kept.birth_nanoseconds < 1000000000)
		kept.has_birth = 1;
	else if (r != sizeof(kept.flags) && r != X86SIM_BSDFLAGS_SIZE)
		kept.flags = 0;
	return kept;
}

static inline uint32_t x86sim_bsdflags_get(const char* lpath, int nofollow)
{
	return x86sim_bsdflags_kept(lpath, nofollow).flags;
}

// path relative to dfd (Linux AT_FDCWD = -100 or a descriptor), as fstatat takes it
static inline struct x86sim_bsdflags x86sim_bsdflags_kept_at(int dfd, const char* path, int nofollow)
{
	if (path[0] == '/' || dfd == -100)
		return x86sim_bsdflags_kept(path, nofollow);
	char buf[1100];
	__simple_snprintf(buf, sizeof(buf), "/proc/self/fd/%d/%s", dfd, path);
	return x86sim_bsdflags_kept(buf, nofollow);
}

static inline struct x86sim_bsdflags x86sim_bsdflags_kept_fd(int fd)
{
	char buf[32];
	return x86sim_bsdflags_kept(x86sim_fd_path(fd, buf), 0);
}

static inline uint32_t x86sim_bsdflags_get_at(int dfd, const char* path, int nofollow)
{
	return x86sim_bsdflags_kept_at(dfd, path, nofollow).flags;
}

static inline uint32_t x86sim_bsdflags_get_fd(int fd)
{
	return x86sim_bsdflags_kept_fd(fd).flags;
}

// Writes the attribute, or removes it where there is no value (conversion/stat/common.c): 0 or a negative Linux errno. A file's owner
// may do so with one that is only to read too.
long x86sim_bsdflags_store(const char* lpath, int nofollow, const void* value, unsigned long size);

// returns 0 or a negative Linux errno
static inline long x86sim_bsdflags_set(const char* lpath, uint32_t v)
{
	struct x86sim_bsdflags kept = x86sim_bsdflags_kept(lpath, 0);
	if (kept.has_birth)
	{
		kept.flags = v;
		return x86sim_bsdflags_store(lpath, 0, &kept, X86SIM_BSDFLAGS_SIZE);
	}
	if (v == 0)
	{
		long r = x86sim_bsdflags_store(lpath, 0, 0, 0);
		return (r == 0 || r == -61 /* ENODATA */) ? 0 : r;
	}
	return x86sim_bsdflags_store(lpath, 0, &v, sizeof(v));
}

// ... and a birth time, the flags as they are
static inline long x86sim_birth_set(const char* lpath, int nofollow, int64_t seconds, uint32_t nanoseconds)
{
	struct x86sim_bsdflags kept = x86sim_bsdflags_kept(lpath, nofollow);
	kept.birth_seconds = seconds;
	kept.birth_nanoseconds = nanoseconds;
	return x86sim_bsdflags_store(lpath, nofollow, &kept, X86SIM_BSDFLAGS_SIZE);
}

// fsctl.c: the lock FSIOC_CAS_BSDFLAGS (and other read-modify-writes of the flags) take, -1 if none
int x86sim_bsdflags_lock(void);
void x86sim_bsdflags_unlock(int fd);

// x86Sim: a UF_TRACKED item's document id. APFS keeps it with the document: a tracked file replaced by a rename over
// it (a safe save, or FileProvider putting a downloaded file in place) or exchanged with RENAME_SWAP hands its id to
// the file now at its path. Ours starts as the inode number's low 32 bits; an id handed over this way is kept in the
// extended attribute "user.x86sim.docid" (a u32) of the file that took it (renameat.c). Without the hand-over the id
// fileproviderd knew a materialized file by stopped resolving ("lookup of docID(...) timed out ... item is stale",
// "ESTALE: opened wrong doc_id in _validate_file_openbyid"): it fetched the file from the extension again and left it
// with a 1970 modification date.
#define X86SIM_DOCID_XATTR "user.x86sim.docid"
// nofollow: lpath's last component is the item itself (not a /proc/self/fd/N link to it)
static inline uint32_t x86sim_docid_get(const char* lpath, unsigned long long ino, uint32_t flags, int nofollow)
{
	if (!(flags & 0x40 /* UF_TRACKED */))
		return 0;
	uint32_t v = 0;
	long r = LINUX_SYSCALL(nofollow ? __NR_lgetxattr : __NR_getxattr, lpath, X86SIM_DOCID_XATTR, &v, sizeof(v));
	if (r == sizeof(v) && v)
		return v;
	return (uint32_t) ino ? (uint32_t) ino : 1;
}

#endif
