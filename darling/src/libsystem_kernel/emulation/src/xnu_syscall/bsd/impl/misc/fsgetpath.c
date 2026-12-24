#include <darling/emulation/conversion/stat/types.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <sys/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/fsgetpath.h>

#include <stdint.h>
#include <sys/errno.h>

#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/ftruncate.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/lstat.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fdpath.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/bsdflags.h>

#if defined(__x86_64__) || defined(__i386__)
#define darling_cpu_relax() __builtin_ia32_pause()
#elif defined(__aarch64__)
#define darling_cpu_relax() __asm__ __volatile__("yield")
#else
#define darling_cpu_relax() do { } while (0)
#endif

// x86Sim: XNU resolves (fsid, object ID) to a path in the file system. Linux cannot look up an
// inode by number, so we answer for the IDs this process has seen through getattrlist
// (ATTR_CMN_FILEID/OBJID, CMNEXT_LINKID), which is what CoreServicesInternal resolves (file
// reference URLs, FSNode). Unknown IDs fail with ENOENT as for a deleted file.
#define FSGP_PATH 1024

// this process's own, used only where the shared table (below) can't be had
#define FSGP_SLOTS 256

static struct fsgp_entry
{
	unsigned int dev;
	unsigned long long ino;
	char path[FSGP_PATH];
} fsgp_cache[FSGP_SLOTS];
static int fsgp_lock;

static void fsgp_acquire(void)
{
	while (__atomic_exchange_n(&fsgp_lock, 1, __ATOMIC_ACQUIRE))
		darling_cpu_relax();
}

static void fsgp_release(void)
{
	__atomic_store_n(&fsgp_lock, 0, __ATOMIC_RELEASE);
}

static unsigned int fsgp_slot(unsigned int dev, unsigned long long ino)
{
	unsigned long long h = (ino ^ ((unsigned long long) dev << 40)) * 0x9E3779B97F4A7C15ull;
	return (unsigned int) (h >> 56) % FSGP_SLOTS;
}

// x86Sim: a table shared by every process of the prefix, so an ID one process handed out resolves in another.
// A bookmark that Safari makes for WebKit's cache directory is resolved in the GPU process; with only the
// per-process cache that failed, CoreServicesInternal took the directory for an iCloud document that isn't
// downloaded (its parent is reachable) and waited in DownloadCloudDocumentSync for ever (Safari then killed
// the GPU process, over and over). A hit is used only if the path still has that ID.
//
// It holds about a million IDs. It had 16384 slots, one for each hash and the last writer's: Spotlight's walk of the
// disk after a boot hands out far more, so an ID that a daemon had kept stopped resolving within seconds. A macOS that
// had been up for half a minute no longer knew its scripting components' names (`osascript -l JavaScript`: "no such
// component"), whose files coreservicesd names by ID.
//
// /private/var/db/x86sim-fileids-2, sparse: the paths are records in a log that wraps, and an index of sets of eight
// ways points at them; in a full set the oldest record makes way. A record is never changed. Moving a directory changes
// the paths of all under it: the move is written down, and applied to a record older than it when that is looked up.
#define FSGP_LOG_SIZE (256ull << 20)
#define FSGP_SETS (1u << 17)
#define FSGP_WAYS 8
#define FSGP_MOVES 4096
#define FSGP_BUSY (~0ull)

struct fsgp_record
{
	unsigned long long pos; // its own, which a reader compares: the log may have wrapped over it
	unsigned long long ino;
	unsigned int dev;
	unsigned int len;
	char path[];
};

struct fsgp_way
{
	unsigned long long ino; // 0: free; FSGP_BUSY: being written
	unsigned long long pos;
};

struct fsgp_moved
{
	unsigned long long number; // its own + 1, once it is whole
	unsigned long long pos;    // the log's end when it was written: the records before it are older
	unsigned int dev;
	unsigned int swap;         // RENAME_SWAP: what was under newpath is under oldpath now, too
	char oldpath[FSGP_PATH];
	char newpath[FSGP_PATH];
};

struct fsgp_table
{
	unsigned long long end;   // of the log: it only grows, and a record is at its position modulo the log's size
	unsigned long long moves; // written so far
	char pad[4096 - 2 * sizeof(unsigned long long)];
	struct fsgp_moved moved[FSGP_MOVES];
	struct fsgp_way way[FSGP_SETS][FSGP_WAYS];
	char log[FSGP_LOG_SIZE] __attribute__((aligned(4096)));
};
static struct fsgp_table* fsgp_table;
static int fsgp_table_state; // 0 not tried, 1 mapped, -1 unavailable

static struct fsgp_table* fsgp_shared_table(void)
{
	int st = __atomic_load_n(&fsgp_table_state, __ATOMIC_ACQUIRE);
	if (st)
		return st > 0 ? fsgp_table : NULL;
	int fd = sys_open("/private/var/db/x86sim-fileids-2", 0x0002 /* O_RDWR */ | 0x0200 /* O_CREAT */ | 0x01000000 /* O_CLOEXEC */, 0666);
	void* m = (void*) -1;
	if (fd >= 0)
	{
		if (sys_ftruncate(fd, sizeof(struct fsgp_table)) == 0)
			m = sys_mmap(NULL, sizeof(struct fsgp_table), 3 /* PROT_READ|PROT_WRITE */, 1 /* MAP_SHARED */, fd, 0);
		sys_close(fd);
	}
	if (m == (void*) -1 || (unsigned long) m > (unsigned long) -4096)
	{
		__atomic_store_n(&fsgp_table_state, -1, __ATOMIC_RELEASE);
		return NULL;
	}
	fsgp_table = m;
	__atomic_store_n(&fsgp_table_state, 1, __ATOMIC_RELEASE);
	return fsgp_table;
}

static struct fsgp_way* fsgp_set(struct fsgp_table* t, unsigned int dev, unsigned long long ino)
{
	unsigned long long h = (ino ^ ((unsigned long long) dev << 40)) * 0x9E3779B97F4A7C15ull;
	return t->way[(h >> 40) % FSGP_SETS];
}

static struct fsgp_record* fsgp_record_at(struct fsgp_table* t, unsigned long long pos)
{
	return (struct fsgp_record*) &t->log[pos % FSGP_LOG_SIZE];
}

// the path of the record at pos in out (FSGP_PATH bytes), if it is still there and (dev, ino)'s
static int fsgp_read(struct fsgp_table* t, unsigned long long pos, unsigned int dev, unsigned long long ino, char* out)
{
	const struct fsgp_record* r = fsgp_record_at(t, pos);
	if (__atomic_load_n(&r->pos, __ATOMIC_ACQUIRE) != pos || r->ino != ino || r->dev != dev)
		return -1;
	unsigned int len = r->len;
	if (!len || len >= FSGP_PATH)
		return -1;
	for (unsigned int i = 0; i < len; i++)
		out[i] = r->path[i];
	out[len] = 0;
	// (written over meanwhile? what was read is then no path of this ID)
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	return __atomic_load_n(&r->pos, __ATOMIC_RELAXED) == pos ? 0 : -1;
}

// (dev, ino)'s newest record: its path in out, its position in *pos
static int fsgp_find(struct fsgp_table* t, unsigned int dev, unsigned long long ino, char* out, unsigned long long* pos)
{
	const struct fsgp_way* set = fsgp_set(t, dev, ino);
	char path[FSGP_PATH];
	int found = 0;
	if (!ino || ino == FSGP_BUSY)
		return -1;
	for (int i = 0; i < FSGP_WAYS; i++)
	{
		if (__atomic_load_n(&set[i].ino, __ATOMIC_ACQUIRE) != ino)
			continue;
		unsigned long long at = __atomic_load_n(&set[i].pos, __ATOMIC_ACQUIRE);
		if ((found && at < *pos) || fsgp_read(t, at, dev, ino, path) < 0)
			continue;
		found = 1;
		*pos = at;
		for (__SIZE_TYPE__ k = 0, len = __simple_strlen(path); k <= len; k++)
			out[k] = path[k];
	}
	return found ? 0 : -1;
}

static int fsgp_same(const char* a, const char* b)
{
	while (*a && *a == *b)
		a++, b++;
	return *a == *b;
}

static void fsgp_add(struct fsgp_table* t, unsigned int dev, unsigned long long ino, const char* path, __SIZE_TYPE__ len)
{
	char known[FSGP_PATH];
	unsigned long long pos = 0;
	unsigned long long end = __atomic_load_n(&t->end, __ATOMIC_ACQUIRE);
	// known already, and not soon written over
	if (fsgp_find(t, dev, ino, known, &pos) == 0 && fsgp_same(known, path) && end - pos < FSGP_LOG_SIZE / 2)
		return;

	unsigned long long size = (sizeof(struct fsgp_record) + len + 1 + 7) & ~7ull;
	do
	{
		pos = end;
		if (pos % FSGP_LOG_SIZE + size > FSGP_LOG_SIZE) // whole, so from the log's start
			pos += FSGP_LOG_SIZE - pos % FSGP_LOG_SIZE;
	} while (!__atomic_compare_exchange_n(&t->end, &end, pos + size, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
	struct fsgp_record* r = fsgp_record_at(t, pos);
	__atomic_store_n(&r->pos, FSGP_BUSY, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	r->ino = ino;
	r->dev = dev;
	r->len = (unsigned int) len;
	for (__SIZE_TYPE__ i = 0; i <= len; i++)
		r->path[i] = path[i];
	__atomic_store_n(&r->pos, pos, __ATOMIC_RELEASE);

	struct fsgp_way* set = fsgp_set(t, dev, ino);
	for (;;)
	{
		// its own way, else a free one, else the oldest. (A way left busy by a program that was killed there is lost,
		// one of eight, unless all are.)
		struct fsgp_way* w = NULL;
		unsigned long long was = 0;
		for (int i = 0; i < FSGP_WAYS; i++)
		{
			unsigned long long is = __atomic_load_n(&set[i].ino, __ATOMIC_ACQUIRE);
			if (is == FSGP_BUSY)
				continue;
			if (is == ino)
			{
				w = &set[i];
				was = is;
				break;
			}
			if (!w || (was && (!is || __atomic_load_n(&set[i].pos, __ATOMIC_RELAXED) < __atomic_load_n(&w->pos, __ATOMIC_RELAXED))))
			{
				w = &set[i];
				was = is;
			}
		}
		if (!w)
		{
			w = &set[pos / 8 % FSGP_WAYS];
			was = FSGP_BUSY;
		}
		if (!__atomic_compare_exchange_n(&w->ino, &was, FSGP_BUSY, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
			continue;
		__atomic_store_n(&w->pos, pos, __ATOMIC_RELEASE);
		__atomic_store_n(&w->ino, ino, __ATOMIC_RELEASE);
		return;
	}
}

void fsgetpath_remember(unsigned int dev, unsigned long long ino, const char* path)
{
	__SIZE_TYPE__ len = __simple_strlen(path);
	if (!ino || !len || len >= FSGP_PATH)
		return;
	struct fsgp_table* t = fsgp_shared_table();
	if (t)
	{
		fsgp_add(t, dev, ino, path, len);
		return;
	}
	struct fsgp_entry* e = &fsgp_cache[fsgp_slot(dev, ino)];
	fsgp_acquire();
	e->dev = dev;
	e->ino = ino;
	for (__SIZE_TYPE__ i = 0; i <= len; i++)
		e->path[i] = path[i];
	fsgp_release();
}

static long fsgetpath_volume_root(const char* buf, unsigned long size, unsigned int dev);

// x86Sim: XNU's fsgetpath follows an object wherever it is renamed to; ours answers from the paths remembered when
// IDs went out, re-checked with lstat. So a renamed file's ID resolved to nothing (ENOENT): a bookmark to a file
// that was renamed (CFURL then resolves it by file ID) failed "The file doesn't exist", where Apple's resolves to
// the new name. sys_renameat / renameatx_np now move the remembered path of the object (and of every entry under a
// renamed directory) to the new location.
#define FSGP_LINUX_O_PATH 010000000
#define FSGP_LINUX_O_NOFOLLOW 0400000
#define FSGP_LINUX_O_CLOEXEC 02000000
#define FSGP_LINUX_AT_SYMLINK_NOFOLLOW 0x100

static int fsgp_guest_path(int ldfd, const char* lpath, char* out, unsigned long size)
{
	int fd = LINUX_SYSCALL(__NR_openat, ldfd, lpath, FSGP_LINUX_O_PATH | FSGP_LINUX_O_NOFOLLOW | FSGP_LINUX_O_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	int rv = fdpath(fd, out, size);
	LINUX_SYSCALL(__NR_close, fd);
	return rv < 0 ? -1 : 0;
}

// whether (dev, ino) has a remembered path, in the shared table or this process's cache
static int fsgp_known(unsigned int dev, unsigned long long ino)
{
	struct fsgp_table* t = fsgp_shared_table();
	char path[FSGP_PATH];
	unsigned long long pos;
	if (t)
		return fsgp_find(t, dev, ino, path, &pos) == 0;
	struct fsgp_entry* e = &fsgp_cache[fsgp_slot(dev, ino)];
	fsgp_acquire();
	int known = ino && e->ino == ino && e->dev == dev;
	fsgp_release();
	return known;
}

void fsgetpath_rename_prepare(int ldfd, const char* lpath, struct fsgp_rename* r)
{
	struct linux_stat lst;
	r->known = r->isdir = 0;
	r->oldpath[0] = 0;
	if (LINUX_SYSCALL(__NR_newfstatat, ldfd, lpath, &lst, FSGP_LINUX_AT_SYMLINK_NOFOLLOW) < 0)
		return;
	stat_unique_file_id(ldfd, lpath, FSGP_LINUX_AT_SYMLINK_NOFOLLOW, &lst); // the ID getattrlist gave out
	r->dev = (unsigned int) lst.st_dev;
	r->ino = lst.st_ino;
	r->isdir = (lst.st_mode & 0170000) == 0040000;
	r->known = fsgp_known(r->dev, r->ino);
	// a directory's own ID need not have gone out for IDs under it to have: its current path for the prefix rewrite
	// (the real one, not the remembered one, which is what getattrlist remembered for the entries under it too)
	if (r->isdir && fsgp_guest_path(ldfd, lpath, r->oldpath, sizeof(r->oldpath)) < 0)
		r->oldpath[0] = 0;
}

static int fsgp_rebase(char* dst, unsigned long size, const char* path, __SIZE_TYPE__ oldlen, const char* newpath)
{
	// path = <old>/<rest> -> <new>/<rest>
	__SIZE_TYPE__ nlen = __simple_strlen(newpath), rlen = __simple_strlen(path + oldlen);
	if (nlen + rlen + 1 > size)
		return -1;
	for (__SIZE_TYPE__ i = 0; i < nlen; i++)
		dst[i] = newpath[i];
	for (__SIZE_TYPE__ i = 0; i <= rlen; i++)
		dst[nlen + i] = path[oldlen + i];
	return 0;
}

// a directory moved from old to new (both guest paths)
struct fsgp_move
{
	unsigned int dev;
	__SIZE_TYPE__ oldlen;
	const char* oldpath;
	const char* newpath;
};

// the move whose old directory holds path (len chars), if any
static const struct fsgp_move* fsgp_match(const struct fsgp_move* m, int n, unsigned int dev, const char* path, __SIZE_TYPE__ len)
{
	for (int j = 0; j < n; j++)
	{
		if (m[j].dev != dev || len <= m[j].oldlen || path[m[j].oldlen] != '/')
			continue;
		__SIZE_TYPE__ k = 0;
		while (k < m[j].oldlen && path[k] == m[j].oldpath[k])
			k++;
		if (k == m[j].oldlen)
			return &m[j];
	}
	return NULL;
}

// writes a directory's move down (with RENAME_SWAP the second, m[1], is the first's reverse)
static void fsgp_note_move(struct fsgp_table* t, const struct fsgp_move* m, int n)
{
	unsigned long long number = __atomic_fetch_add(&t->moves, 1, __ATOMIC_ACQ_REL);
	struct fsgp_moved* w = &t->moved[number % FSGP_MOVES];
	__atomic_store_n(&w->number, 0, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	w->pos = __atomic_load_n(&t->end, __ATOMIC_ACQUIRE);
	w->dev = m->dev;
	w->swap = n > 1;
	for (__SIZE_TYPE__ i = 0, len = __simple_strlen(m->oldpath); i <= len; i++)
		w->oldpath[i] = m->oldpath[i];
	for (__SIZE_TYPE__ i = 0, len = __simple_strlen(m->newpath); i <= len; i++)
		w->newpath[i] = m->newpath[i];
	__atomic_store_n(&w->number, number + 1, __ATOMIC_RELEASE);
}

// applies the moves written down since the record at pos to its path. 1 if any changed it
static int fsgp_follow_moves(struct fsgp_table* t, unsigned int dev, unsigned long long pos, char* path)
{
	unsigned long long last = __atomic_load_n(&t->moves, __ATOMIC_ACQUIRE);
	int changed = 0;
	for (unsigned long long i = last > FSGP_MOVES ? last - FSGP_MOVES : 0; i < last; i++)
	{
		const struct fsgp_moved* w = &t->moved[i % FSGP_MOVES];
		if (__atomic_load_n(&w->number, __ATOMIC_ACQUIRE) != i + 1 || w->pos <= pos || w->dev != dev)
			continue;
		char oldpath[FSGP_PATH], newpath[FSGP_PATH], moved[FSGP_PATH];
		for (int k = 0; k < FSGP_PATH; k++)
			oldpath[k] = w->oldpath[k], newpath[k] = w->newpath[k];
		oldpath[FSGP_PATH - 1] = newpath[FSGP_PATH - 1] = 0;
		int n = w->swap ? 2 : 1;
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		if (__atomic_load_n(&w->number, __ATOMIC_RELAXED) != i + 1)
			continue;
		struct fsgp_move m[2] = {
			{ dev, __simple_strlen(oldpath), oldpath, newpath },
			{ dev, __simple_strlen(newpath), newpath, oldpath },
		};
		const struct fsgp_move* mv = fsgp_match(m, n, dev, path, __simple_strlen(path));
		if (!mv || fsgp_rebase(moved, sizeof(moved), path, mv->oldlen, mv->newpath) < 0)
			continue;
		for (__SIZE_TYPE__ k = 0, len = __simple_strlen(moved); k <= len; k++)
			path[k] = moved[k];
		changed = 1;
	}
	return changed;
}

// the remembered paths under the moved directories: noted in the shared table; rewritten in this process's own, each
// at most once, by the first move that holds it: with RENAME_SWAP the two moves are A -> B and B -> A, and a second
// pass would undo the first
static void fsgp_move_dirs(const struct fsgp_move* m, int n)
{
	if (!n)
		return;
	struct fsgp_table* t = fsgp_shared_table();
	if (t)
	{
		fsgp_note_move(t, m, n);
		return;
	}
	fsgp_acquire();
	for (unsigned int i = 0; i < FSGP_SLOTS; i++)
	{
		struct fsgp_entry* e = &fsgp_cache[i];
		if (!e->ino)
			continue;
		__SIZE_TYPE__ len = __simple_strlen(e->path);
		const struct fsgp_move* mv = fsgp_match(m, n, e->dev, e->path, len);
		char moved[FSGP_PATH];
		if (mv && fsgp_rebase(moved, sizeof(moved), e->path, mv->oldlen, mv->newpath) == 0)
			for (__SIZE_TYPE__ k = 0, ml = __simple_strlen(moved); k <= ml; k++)
				e->path[k] = moved[k];
	}
	fsgp_release();
}

// after a rename: the objects of r[0..n) are now at (ldfd[i], lpath[i])
static void fsgp_renamed(const int* ldfd, const char* const* lpath, const struct fsgp_rename* r, int n)
{
	char newpath[2][FSGP_PATH];
	int have[2] = { 0, 0 };
	struct fsgp_move m[2];
	int nm = 0;
	for (int i = 0; i < n; i++)
	{
		if (!r[i].known && !(r[i].isdir && r[i].oldpath[0]))
			continue;
		if (fsgp_guest_path(ldfd[i], lpath[i], newpath[i], sizeof(newpath[i])) < 0)
			continue;
		have[i] = 1;
		__SIZE_TYPE__ oldlen = __simple_strlen(r[i].oldpath);
		if (r[i].isdir && oldlen >= 2)
			m[nm++] = (struct fsgp_move) { r[i].dev, oldlen, r[i].oldpath, newpath[i] };
	}
	fsgp_move_dirs(m, nm);
	// the objects themselves, after the directory pass (a swapped directory's own path is under neither move)
	for (int i = 0; i < n; i++)
		if (have[i] && r[i].known)
			fsgetpath_remember(r[i].dev, r[i].ino, newpath[i]);
}

void fsgetpath_rename_done(int ldfd, const char* lpath, const struct fsgp_rename* r)
{
	fsgp_renamed(&ldfd, &lpath, r, 1);
}

void fsgetpath_rename_swap_done(int ldfd1, const char* lpath1, const struct fsgp_rename* r1, int ldfd2, const char* lpath2,
		const struct fsgp_rename* r2)
{
	int fds[2] = { ldfd1, ldfd2 };
	const char* paths[2] = { lpath1, lpath2 };
	struct fsgp_rename r[2] = { *r1, *r2 };
	fsgp_renamed(fds, paths, r, 2);
}

// x86Sim: whether the item at guest path (lstat'ed into st) answers to objid as its document id (bsdflags.h
// x86sim_docid_get: one a rename handed over is not its inode number)
static int fsgp_docid_is(const char* path, const darling_stat64_t* st, unsigned long long objid)
{
	if (objid > 0xffffffffull || !(st->st_flags & 0x40 /* UF_TRACKED */))
		return 0;
	struct vchroot_expand_args vc;
	vc.flags = 0;
	vc.dfd = get_perthread_wd();
	__SIZE_TYPE__ len = __simple_strlen(path);
	if (len >= sizeof(vc.path))
		return 0;
	for (__SIZE_TYPE__ i = 0; i <= len; i++)
		vc.path[i] = path[i];
	if (vchroot_expand(&vc) < 0)
		return 0;
	char buf[1100];
	const char* lp = vc.path;
	if (vc.path[0] != '/' && vc.dfd != -100)
	{
		__simple_snprintf(buf, sizeof(buf), "/proc/self/fd/%d/%s", vc.dfd, vc.path);
		lp = buf;
	}
	return x86sim_docid_get(lp, st->st_ino, st->st_flags, 1) == (uint32_t) objid;
}

// Linux path of (ldfd, lpath) in buf
static const char* fsgp_lpath(int ldfd, const char* lpath, char* buf, unsigned long size)
{
	if (lpath[0] == '/' || ldfd == -100)
		return lpath;
	__simple_snprintf(buf, size, "/proc/self/fd/%d/%s", ldfd, lpath);
	return buf;
}

void fsgetpath_docid_prepare(int ldfd, const char* lpath, struct fsgp_docid* d)
{
	struct linux_stat lst;
	char buf[1100];
	d->docid = 0;
	if (LINUX_SYSCALL(__NR_newfstatat, ldfd, lpath, &lst, FSGP_LINUX_AT_SYMLINK_NOFOLLOW) < 0 || (lst.st_mode & 0170000) == 0120000)
		return;
	const char* lp = fsgp_lpath(ldfd, lpath, buf, sizeof(buf));
	d->dev = (unsigned int) lst.st_dev;
	d->docid = x86sim_docid_get(lp, lst.st_ino, x86sim_bsdflags_get(lp, 1), 1);
}

void fsgetpath_docid_done(int ldfd, const char* lpath, const struct fsgp_docid* d)
{
	struct linux_stat lst;
	char buf[1100], gpath[FSGP_PATH];
	if (LINUX_SYSCALL(__NR_newfstatat, ldfd, lpath, &lst, FSGP_LINUX_AT_SYMLINK_NOFOLLOW) < 0 || (lst.st_mode & 0170000) == 0120000)
		return;
	if (!d->docid)
		return;   // the item that came here takes no id from this path
	const char* lp = fsgp_lpath(ldfd, lpath, buf, sizeof(buf));
	int lk = x86sim_bsdflags_lock();
	uint32_t flags = x86sim_bsdflags_get(lp, 1);
	if ((uint32_t) lst.st_ino == d->docid)
		LINUX_SYSCALL(__NR_lremovexattr, lp, X86SIM_DOCID_XATTR);
	else
		LINUX_SYSCALL(__NR_lsetxattr, lp, X86SIM_DOCID_XATTR, &d->docid, sizeof(d->docid), 0);
	if (!(flags & 0x40))
		x86sim_bsdflags_set(lp, flags | 0x40);
	x86sim_bsdflags_unlock(lk);
	if (fsgp_guest_path(ldfd, lpath, gpath, sizeof(gpath)) == 0)
		fsgetpath_remember(d->dev, d->docid, gpath);
}

// a RENAME_SWAP sent the item that had docid d away from (ldfd, lpath): it no longer answers to that id
void fsgetpath_docid_drop(int ldfd, const char* lpath, const struct fsgp_docid* gone, const struct fsgp_docid* kept)
{
	struct linux_stat lst;
	char buf[1100];
	if (!gone->docid || LINUX_SYSCALL(__NR_newfstatat, ldfd, lpath, &lst, FSGP_LINUX_AT_SYMLINK_NOFOLLOW) < 0 ||
			(lst.st_mode & 0170000) == 0120000)
		return;
	const char* lp = fsgp_lpath(ldfd, lpath, buf, sizeof(buf));
	if (kept->docid)
		return;   // it took the other path's id (fsgetpath_docid_done)
	// untracked there: neither the id it carried nor its inode's
	int lk = x86sim_bsdflags_lock();
	uint32_t flags = x86sim_bsdflags_get(lp, 1);
	LINUX_SYSCALL(__NR_lremovexattr, lp, X86SIM_DOCID_XATTR);
	if (flags & 0x40)
		x86sim_bsdflags_set(lp, flags & ~0x40u);
	x86sim_bsdflags_unlock(lk);
}

// whether what is at path now is the object: a file that was deleted (or replaced by a rename over it) has an ID that
// resolves to nothing, not to whatever has its path, and inodes get reused. A document id (getattrlist
// ATTR_CMN_DOCUMENT_ID) is the inode's low 32 bits
static int fsgp_is(const char* path, unsigned int dev, unsigned long long objid)
{
	darling_stat64_t st;
	return sys_lstat64(path, &st) == 0 && (unsigned int) st.st_dev == dev &&
			(st.st_ino == objid || (objid <= 0xffffffffull && (uint32_t) st.st_ino == objid) || fsgp_docid_is(path, &st, objid));
}

long sys_fsgetpath(const char* buf, unsigned long size, void* fsid, unsigned long long objid)
{
	if (!buf || !fsid)
		return -EFAULT;
	unsigned int dev = ((unsigned int*) fsid)[0];
	long rv = -ENOENT;
	char hit[FSGP_PATH];
	hit[0] = 0;
	struct fsgp_table* t = fsgp_shared_table();
	unsigned long long pos;
	if (t)
	{
		if (fsgp_find(t, dev, objid, hit, &pos) < 0)
			hit[0] = 0;
		else if (!fsgp_is(hit, dev, objid))
		{
			if (fsgp_follow_moves(t, dev, pos, hit) && fsgp_is(hit, dev, objid))
				fsgetpath_remember(dev, objid, hit);
			else
				hit[0] = 0;
		}
	}
	else
	{
		struct fsgp_entry* e = &fsgp_cache[fsgp_slot(dev, objid)];
		fsgp_acquire();
		if (objid && e->ino == objid && e->dev == dev)
		{
			for (__SIZE_TYPE__ i = 0, len = __simple_strlen(e->path); i <= len; i++)
				hit[i] = e->path[i];
		}
		fsgp_release();
		if (hit[0] && !fsgp_is(hit, dev, objid))
			hit[0] = 0;
	}
	if (hit[0])
	{
		__SIZE_TYPE__ len = __simple_strlen(hit);
		if (len + 1 > size)
			return -ENOSPC;
		for (__SIZE_TYPE__ i = 0; i <= len; i++)
			((char*) buf)[i] = hit[i];
		return len + 1;
	}
	if (rv == -ENOENT && objid == 2)
		rv = fsgetpath_volume_root(buf, size, dev);
	return rv;
}

// x86Sim: object id 2 is the root directory of an APFS/HFS volume (revisiond opens a volume by (fsid, 2) for its
// document-id library; "Failed creating library for 58"). Linux roots have other inode numbers: the mount point
// is found from any path of that device the table knows, walking up while the parent is on the same device.
static long fsgetpath_volume_root(const char* buf, unsigned long size, unsigned int dev)
{
	struct fsgp_table* t = fsgp_shared_table();
	if (!t)
		return -ENOENT;
	char path[FSGP_PATH];
	int found = 0;
	for (unsigned int i = 0; i < FSGP_SETS * FSGP_WAYS && !found; i++)
	{
		const struct fsgp_way* w = &t->way[i / FSGP_WAYS][i % FSGP_WAYS];
		unsigned long long ino = __atomic_load_n(&w->ino, __ATOMIC_ACQUIRE);
		darling_stat64_t st;
		found = ino && ino != FSGP_BUSY && fsgp_read(t, __atomic_load_n(&w->pos, __ATOMIC_ACQUIRE), dev, ino, path) == 0 &&
				path[0] == '/' && sys_lstat64(path, &st) == 0 && (unsigned int) st.st_dev == dev;
	}
	if (!found)
		return -ENOENT;
	for (;;)
	{
		__SIZE_TYPE__ len = __simple_strlen(path);
		while (len > 1 && path[len - 1] != '/')
			len--;
		if (len <= 1)
		{
			darling_stat64_t st;
			if (sys_lstat64("/", &st) == 0 && (unsigned int) st.st_dev == dev)
				path[0] = '/', path[1] = 0;
			break;
		}
		char parent[FSGP_PATH];
		for (__SIZE_TYPE__ k = 0; k < len - 1; k++)
			parent[k] = path[k];
		parent[len - 1] = 0;
		darling_stat64_t st;
		if (sys_lstat64(parent, &st) != 0 || (unsigned int) st.st_dev != dev)
			break;
		for (__SIZE_TYPE__ k = 0; k < len; k++)
			path[k] = parent[k];
	}
	__SIZE_TYPE__ len = __simple_strlen(path);
	if (len + 1 > size)
		return -ENOSPC;
	for (__SIZE_TYPE__ k = 0; k <= len; k++)
		((char*) buf)[k] = path[k];
	return len + 1;
}

// x86Sim: openbyid_np (BSD 479) was missing (ENOSYS). APFS opens a file by its object id or by its document id;
// GenerationalStorage resolves a document id that way (GSLibraryResolveDocumentId2: openbyid_np, then checks the
// document id of what it opened), and FileProviderResolver with it every "did=" item identifier: Preview could
// not open a file handed over by Files ("Error resolving bookmark ... did=... -1005"). Resolved like fsgetpath,
// then opened by path.
long sys_openbyid_np(void* fsid, void* objid, int oflags)
{
	char path[FSGP_PATH];
	if (!fsid || !objid)
		return -EFAULT;
	long rv = sys_fsgetpath(path, sizeof(path), fsid, *(unsigned long long*) objid);
	if (rv < 0)
		return rv;
	return sys_open(path, oflags, 0);
}
