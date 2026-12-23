
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include "name_equivalence.h"
#ifdef TEST
#	include <unistd.h>
#	include <sys/stat.h>
#	include <sys/syscall.h>
#	include <stdio.h>
#	include <stdbool.h>
#	include <stdlib.h>
#	include <string.h>
#	include <errno.h>
#	include <dirent.h>
#	include <fcntl.h>

#	define LINUX_SYSCALL(...) ({ int __rv = syscall(__VA_ARGS__); if (__rv == -1) __rv = -errno; __rv; })
#	define LINUX_ENOENT ENOENT
#	define LINUX_ELOOP ELOOP
#	define LINUX_ENAMETOOLONG ENAMETOOLONG

#	define LINUX_S_IFMT S_IFMT
#	define LINUX_S_IFLNK S_IFLNK

#	define LINUX_O_RDONLY O_RDONLY

#	define __simple_sprintf sprintf
#	define linux_dirent64 dirent
typedef struct stat stat_t;
#else
#	include <stdbool.h>
#   include <stddef.h>

#	include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#	include <darling/emulation/common/base.h>
#	include <darling/emulation/other/mach/lkm.h>
#	include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#	include <darling/emulation/common/simple.h>
#	include <darling/emulation/conversion/dirent/getdirentries.h>
#	include <darling/emulation/conversion/errno.h>
#	include <darling/emulation/conversion/fcntl/open.h>
#	include <darling/emulation/conversion/duct_errno.h>
#	include <darling/emulation/conversion/stat/common.h>
#	include <darling/emulation/xnu_syscall/bsd/impl/dirent/getdirentries.h>
#	include <darling/emulation/conversion/common_at.h>

#include <darlingserver/rpc.h>

#ifndef __NR_openat2
#define __NR_openat2 437 // the same on every Linux architecture
#endif

typedef struct linux_stat stat_t;

struct _xlocale;
typedef struct _xlocale* locale_t;

#define LC_C_LOCALE ((locale_t)NULL)

extern __SIZE_TYPE__ strlen(const char* s);
extern char* strcpy(char* dest, const char* src);
extern int strcmp(const char* str1, const char* str2);
extern int strncmp(const char* str1, const char* str2, __SIZE_TYPE__ n);
extern int strncasecmp_l(const char* str1, const char* str2, __SIZE_TYPE__ n, locale_t locale);
extern char* strcat(char* dest, const char* src);
extern char *strchr(const char *s, int c);
extern void *memcpy(void *dest, const void *src, __SIZE_TYPE__ n);
extern void* memmove(void* dest, const void* src, __SIZE_TYPE__ n);
extern int memcmp(const void* dest, const void* src, __SIZE_TYPE__ n);

#define LINUX_S_IFMT 00170000
#define LINUX_S_IFLNK 0120000

#endif

static bool next_component(const char* from, const char** end);

static char prefix_path[4096] = {0}; // MUST NOT end with '/'
static int prefix_path_len = -1;

static const char EXIT_PATH[] = "/Volumes/SystemRoot";

#ifndef TEST
#ifdef VARIANT_DYLD
#define icase_enabled false
#else
#define icase_enabled true
#endif

#else
static bool icase_enabled = true;
#endif

static const int MAX_SYMLINK_DEPTH = 10;

struct context
{
	const char* current_root;
	int current_root_len;

	char current_path[4096];
	int current_path_len;

	int symlink_depth;
	bool unknown_component;
	bool follow;
};

static int vchroot_run(const char* path, struct context* ctxt);
#ifdef __aarch64__
static bool walk_whole(const char* input, struct context* ctxt);
static const char* walk_ahead(const char* input, struct context* ctxt);
#endif

#ifndef TEST
VISIBLE
#endif
int __darling_vchroot(int dfd)
{
	int rv;

#ifndef TEST
	rv = errno_linux_to_bsd(dserver_rpc_vchroot(dfd));
	if (rv != 0)
		return rv;
#endif

	char buf[50];

	__simple_sprintf(buf, "/proc/self/fd/%d", dfd);

	#if defined(__NR_readlink)
		rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, prefix_path, sizeof(prefix_path) - 1);
	#else
		rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, prefix_path, sizeof(prefix_path) - 1);
	#endif
	prefix_path[rv] = '\0';
	prefix_path_len = rv;

	return 0;
}

#ifndef TEST
VISIBLE
int __darling_vchroot_expand(const char* path, char* out)
{
	struct vchroot_expand_args a = {
		.dfd = -100,
		.flags = 0
	};

	strcpy(a.path, path);

	int rv = vchroot_expand(&a);

	strcpy(out, a.path);
	return rv;
}
#endif

static void init_vchroot_path(void)
{
	uint64_t tmp_len;
	int code = dserver_rpc_vchroot_path(prefix_path, sizeof(prefix_path), &tmp_len);
	if (code < 0) {
		__simple_kprintf("Failed to get vchroot path: %d\n", code);
		__simple_abort();
	}

	prefix_path_len = (int)tmp_len;
}

#ifndef TEST
// x86Sim: fast path. The walk below lstat()s every component of every path (installd's post-boot scan: ~21,000
// lstat/s; every dyld load, every open/stat of an app). openat2() resolves the whole path in the kernel with the same
// meaning: RESOLVE_IN_ROOT on a descriptor of the prefix makes absolute symlinks resolve inside the prefix, as the walk
// does. Paths into the real root (/Volumes/SystemRoot/...) are resolved with RESOLVE_NO_SYMLINKS (the walk resolves an
// absolute symlink there inside the prefix, the kernel would not). Everything unusual goes the old way: "..", /proc,
// a nested /Volumes/SystemRoot, a result inside the prefix's /proc or /Volumes/SystemRoot mounts, any error. A missing
// last component (create, probes of absent files) resolves its directory this way and runs the walk for the last
// component only (its case-insensitive lookup, a dangling symlink). Nothing is cached, so nothing goes stale.
#define VCH_O_PATH 010000000
#define VCH_O_DIRECTORY 0200000
#define VCH_O_NOFOLLOW 0400000
#define VCH_O_CLOEXEC 02000000
#define VCH_RESOLVE_NO_MAGICLINKS 0x02
#define VCH_RESOLVE_NO_SYMLINKS 0x04
#define VCH_RESOLVE_IN_ROOT 0x10
#define VCH_FALLBACK (-100000)
struct vch_open_how { unsigned long long flags, mode, resolve; };
static int vch_fast_off;
static int vch_prefix_fd = -1;
static unsigned long long vch_prefix_dev, vch_prefix_ino;

static int vch_prefix_fd_get(void)
{
	stat_t st;
	// the process may have closed our descriptor (closefrom) and reused its number: check it still is the prefix
	if (vch_prefix_fd >= 0 && LINUX_SYSCALL(__NR_fstat, vch_prefix_fd, &st) == 0 &&
		st.st_dev == vch_prefix_dev && st.st_ino == vch_prefix_ino)
		return vch_prefix_fd;
	int fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, prefix_path, VCH_O_PATH | VCH_O_DIRECTORY | VCH_O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (LINUX_SYSCALL(__NR_fstat, fd, &st) != 0)
	{
		LINUX_SYSCALL(__NR_close, fd);
		return -1;
	}
	vch_prefix_dev = st.st_dev;
	vch_prefix_ino = st.st_ino;
	vch_prefix_fd = fd;
	return fd;
}

// is `p` (at a component start, after a '/') "Volumes/SystemRoot" followed by '/' or the end
static bool vch_is_exit_component(const char* p)
{
	return strncasecmp_l(p, EXIT_PATH + 1, sizeof(EXIT_PATH) - 2, LC_C_LOCALE) == 0 &&
		(p[sizeof(EXIT_PATH) - 2] == '/' || p[sizeof(EXIT_PATH) - 2] == '\0');
}

// paths the fast path leaves to the walk: "..", a /Volumes/SystemRoot anywhere, a leading /proc (in the prefix)
static bool vch_plain(const char* path, bool in_prefix)
{
	if (in_prefix && strncmp(path, "/proc", 5) == 0 && (path[5] == '/' || path[5] == '\0'))
		return false;
	for (const char* p = path; *p; p++)
	{
		if (*p != '/')
			continue;
		if (p[1] == '.' && p[2] == '.' && (p[3] == '/' || p[3] == '\0'))
			return false;
		if (vch_is_exit_component(p + 1))
			return false;
	}
	return true;
}

// resolve `path` (absolute, in the prefix or in the real root): the Linux path in `out` and its length,
// -LINUX_ENOENT, or VCH_FALLBACK (or another negative error) for "use the walk"
static int vch_resolve(const char* path, bool in_prefix, bool follow, char* out, int outsize)
{
	struct vch_open_how how = {
		.flags = VCH_O_PATH | VCH_O_CLOEXEC | (follow ? 0 : VCH_O_NOFOLLOW),
		.mode = 0,
		.resolve = VCH_RESOLVE_NO_MAGICLINKS | (in_prefix ? VCH_RESOLVE_IN_ROOT : VCH_RESOLVE_NO_SYMLINKS),
	};
	int dfd = LINUX_AT_FDCWD;
	if (in_prefix)
	{
		dfd = vch_prefix_fd_get();
		if (dfd < 0)
			return VCH_FALLBACK;
	}
	int fd = LINUX_SYSCALL(__NR_openat2, dfd, path, &how, sizeof(how));
	if (fd < 0)
	{
		if (fd == -38 /* ENOSYS */ || fd == -22 /* EINVAL: unknown openat2 flags */)
			vch_fast_off = 1;
		return fd;
	}
	char buf[50];
	__simple_sprintf(buf, "/proc/self/fd/%d", fd);
	int rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, out, outsize - 1);
	LINUX_SYSCALL(__NR_close, fd);
	if (rv <= 0 || rv >= outsize - 1)
		return VCH_FALLBACK;
	out[rv] = '\0';
	if (in_prefix)
	{
		// must be the prefix or below it, and not inside its /proc or /Volumes/SystemRoot mounts
		if (rv < prefix_path_len || strncmp(out, prefix_path, prefix_path_len) != 0 ||
			(out[prefix_path_len] != '/' && out[prefix_path_len] != '\0'))
			return VCH_FALLBACK;
		const char* rest = out + prefix_path_len;
		if ((strncmp(rest, "/proc", 5) == 0 && (rest[5] == '/' || rest[5] == '\0')) ||
			(rest[0] == '/' && vch_is_exit_component(rest + 1)))
			return VCH_FALLBACK;
	}
	return rv;
}

// x86Sim: "/proc/<pid>/<file>" for a few plain files of the prefix's procfs. The walk lstat()s /proc, /proc/<pid>
// and the file for each: launchd_sim reads /proc/<pid>/stat and cmdline of the requestor for every lookup it logs
// (~2,000 lstat a second while an app launches). None of them is a symlink (unlike /proc/self, exe, cwd, root, fd/),
// so the walk's result is the prefix followed by the path; a pid that doesn't exist fails in the caller's syscall.
static bool vch_proc_file(const char* path)
{
	static const char* const files[] = { "stat", "cmdline", "status", "statm", "comm", "environ", "auxv", NULL };
	if (strncmp(path, "/proc/", 6) != 0 || path[6] < '1' || path[6] > '9')
		return false;
	const char* p = path + 6;
	while (*p >= '0' && *p <= '9')
		p++;
	if (*p++ != '/')
		return false;
	for (int i = 0; files[i]; i++)
		if (strcmp(p, files[i]) == 0)
			return true;
	return false;
}

// true if it produced the result (ctxt->current_path, *out_rv); false: run the walk as before
static bool vchroot_fast(struct context* ctxt, const char* input_path, int* out_rv)
{
	char path[4096];
	bool in_prefix;
	int n;

	if (vch_fast_off)
		return false;

	if (*input_path == '/')
	{
		if (ctxt->current_root_len == 0)
			return false;
		if (vch_is_exit_component(input_path + 1))
		{
			const char* rest = input_path + sizeof(EXIT_PATH) - 1;
			if (*rest != '/')
				return false;
			in_prefix = false;
			n = strlen(rest);
			if (n + 1 > (int)sizeof(path))
				return false;
			memcpy(path, rest, n + 1);
		}
		else
		{
			in_prefix = true;
			n = strlen(input_path);
			if (n + 1 > (int)sizeof(path))
				return false;
			memcpy(path, input_path, n + 1);
			if (vch_proc_file(path) && prefix_path_len + n + 1 <= (int)sizeof(ctxt->current_path))
			{
				memcpy(ctxt->current_path, prefix_path, prefix_path_len);
				memcpy(ctxt->current_path + prefix_path_len, path, n + 1);
				ctxt->current_path_len = prefix_path_len + n;
				*out_rv = 0;
				return true;
			}
		}
	}
	else
	{
		// relative to a directory (ctxt->current_path, a Linux path): in the prefix or in the real root
		in_prefix = ctxt->current_root_len > 0;
		const char* dir = ctxt->current_path + ctxt->current_root_len;
		int dl = ctxt->current_path_len - ctxt->current_root_len;
		int il = strlen(input_path);
		if (dl + il + 2 > (int)sizeof(path))
			return false;
		memcpy(path, dir, dl);
		path[dl] = '/';
		memcpy(path + dl + 1, input_path, il + 1);
		n = dl + 1 + il;
	}

	if (!vch_plain(path, in_prefix))
		return false;

	int rv = vch_resolve(path, in_prefix, ctxt->follow, ctxt->current_path, sizeof(ctxt->current_path));
	if (rv >= 0)
	{
		if (rv == 1 && ctxt->current_path[0] == '/')
		{
			rv = 0;
			ctxt->current_path[0] = '\0';
		}
		ctxt->current_path_len = rv;
		*out_rv = 0;
		return true;
	}
	if (rv != -LINUX_ENOENT)
		return false;

	// the last component is missing (or a dangling symlink): resolve its directory, walk the last component
	char* slash = path + n;
	while (slash > path && *slash != '/')
		slash--;
	const char* last = slash + 1;
	if (*last == '\0' || slash == path)
		return false;
	*slash = '\0';
	char parent[4096];
	rv = vch_resolve(path, in_prefix, true, parent, sizeof(parent));
	if (rv < 0)
		return false;
	if (rv == 1 && parent[0] == '/')
	{
		rv = 0;
		parent[0] = '\0';
	}
	memcpy(ctxt->current_path, parent, rv + 1);
	ctxt->current_path_len = rv;
	if (in_prefix)
	{
		ctxt->current_root = prefix_path;
		ctxt->current_root_len = prefix_path_len;
	}
	else
	{
		ctxt->current_root = "";
		ctxt->current_root_len = 0;
	}
	*out_rv = vchroot_run(last, ctxt);
	return true;
}
#endif


int vchroot_expand(struct vchroot_expand_args* args)
{
	struct context ctxt;

#ifndef TEST
	if (prefix_path_len == -1)
		init_vchroot_path();
#endif

	ctxt.unknown_component = false;
	ctxt.symlink_depth = 0;
	ctxt.current_root = prefix_path;
	ctxt.current_root_len = prefix_path_len;
	ctxt.follow = !!(args->flags & VCHROOT_FOLLOW);

	const char* input_path = args->path;

	// A Mac's kernel takes no path of MAXPATHLEN (1024) bytes or more, its terminating NUL included: ENAMETOOLONG,
	// which is how a walk that follows symlinks ends at a link to its own directory (the macOS SDK's
	// Ruby.framework/Versions/2.6/Headers/ruby/ruby -> .). Without the limit clang-stat-cache's walk of the SDK went on
	// ("ruby/ruby/ruby/...") until a path passed the 4096 bytes its callers copy it into, on their stacks.
	for (size_t i = 0; input_path[i] != '\0'; i++)
		if (i == 1023)
			return -LINUX_ENAMETOOLONG;

	// x86Sim: "/.nofollow/<path>" (Darwin 23+) is <path> resolved without following symlinks (O_NOFOLLOW_ANY).
	// iOS 27's Foundation builds such paths (NSFileManager moves, nsurlsessiond's download hand-off, mobileassetd);
	// taken literally they landed in <prefix>/.nofollow/..., a tree nothing else sees (Siri/Spotlight assets never
	// reached mobileassetd's staging). Strip the prefix; the last component isn't followed.
	if (strncmp(input_path, "/.nofollow/", 11) == 0)
	{
		input_path += 10;
		ctxt.follow = false;
	}

	if (strncmp(input_path, "/.resolve/", 10) == 0)
	{
		const char* rest = input_path + 10;
		while (*rest >= '0' && *rest <= '9')
			rest++;
		if (rest > input_path + 10 && *rest == '/')
			input_path = rest;
	}

	if (*input_path == '\0')
		return -LINUX_ENOENT;

	if (*input_path != '/')
	{
		char buf[50];

		if (args->dfd != -100)
			__simple_sprintf(buf, "/proc/self/fd/%d", args->dfd);
		else
			strcpy(buf, "/proc/self/cwd");

		#if defined(__NR_readlink)
			int rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, ctxt.current_path, sizeof(ctxt.current_path) - 1);
		#else
			int rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, ctxt.current_path, sizeof(ctxt.current_path) - 1);
		#endif

		if (rv < 0)
			return rv;
		
		// If we got "/", then turn it into "", because our algorithm will add a trailing slash later
		if (rv == 1 && ctxt.current_path[0] == '/')
		{
			ctxt.current_path[0] = '\0';
			ctxt.current_path_len = 0;
		}
		else
		{
			ctxt.current_path_len = rv;
			ctxt.current_path[rv] = '\0';
		}

		// Are we outside the vchrooted area already?
		if (ctxt.current_path_len < ctxt.current_root_len || strncmp(ctxt.current_path, ctxt.current_root, ctxt.current_root_len) != 0)
		{
			ctxt.current_root = "";
			ctxt.current_root_len = 0;
		}
	}

	int rv;
#ifndef TEST
	if (!vchroot_fast(&ctxt, input_path, &rv)) // x86Sim
#endif
		rv = vchroot_run(input_path, &ctxt);
	if (ctxt.current_path_len > 0)
		strcpy(args->path, ctxt.current_path);
	else
		strcpy(args->path, "/");

	return rv;
}

#ifdef __aarch64__
static bool walk_whole(const char* input, struct context* ctxt)
{
	char whole[4096];
	const bool absolute = *input == '/';
	const char* from = absolute ? ctxt->current_root : ctxt->current_path;
	int base = absolute ? ctxt->current_root_len : ctxt->current_path_len;
	while (*input == '/')
		input++;
	int length = 0;
	for (const char* part = input; *part; )
	{
		const char* end = part;
		while (*end && *end != '/')
			end++;
		const int n = end - part;
		if (n == 0 || (n == 1 && part[0] == '.') || (n == 2 && part[0] == '.' && part[1] == '.'))
			return false;
		length = end - input;
		if (!*end)
			break;
		part = end + 1;
		if (!*part)
			return false; // (a slash at the end)
	}
	if (length == 0 || base + length + 2 > (int) sizeof(whole))
		return false;
	memcpy(whole, from, base);
	whole[base] = '/';
	memcpy(whole + base + 1, input, length + 1);
	// (the way out, <prefix>/Volumes/SystemRoot/<path>, is Linux's own <path>, as the walk has it: by its name alone.
	// Where every process's own libraries are, .../usr/local/libexec/darling/usr/lib/system: ten looks a library.)
	const char* new_root = ctxt->current_root;
	if (ctxt->current_root_len > 0 && strncasecmp_l(whole + ctxt->current_root_len, EXIT_PATH, sizeof(EXIT_PATH) - 1, LC_C_LOCALE) == 0)
	{
		const char* next = whole + ctxt->current_root_len + sizeof(EXIT_PATH) - 1;
		if (*next == 0)
			return false;
		if (*next == '/')
		{
			length = strlen(next + 1);
			if (length == 0)
				return false;
			memmove(whole + 1, next + 1, length + 1);
			whole[0] = '/';
			base = 0;
			new_root = "";
		}
	}
	// (O_PATH: nothing is opened for reading, no device or FIFO is touched; with O_NOFOLLOW a link as the last part
	// is itself the answer, which is what a walk that does not follow gives)
	struct { unsigned long long flags, mode, resolve; } how = { 010000000 /* O_PATH */ | 02000000 /* O_CLOEXEC */
		| (ctxt->follow ? 0 : 0100000 /* O_NOFOLLOW, arm64's */), 0, 0x04 /* RESOLVE_NO_SYMLINKS */ };
	int fd = LINUX_SYSCALL(437 /* openat2 */, LINUX_AT_FDCWD, whole, &how, sizeof(how));
	if (fd < 0)
		return false;
	LINUX_SYSCALL(__NR_close, fd);
	memcpy(ctxt->current_path, whole, base + length + 2);
	ctxt->current_path_len = base + 1 + length;
	if (new_root != ctxt->current_root)
	{
		ctxt->current_root = new_root;
		ctxt->current_root_len = 0;
	}
	return true;
}

// For a path that is not all there as written: the longest start of it that is becomes the walk's place, and what
// is left of the path is the answer (the path itself when no start of it is).
static const char* walk_ahead(const char* input, struct context* ctxt)
{
	char part[4096];
	int ends[64], count = 0;
	const char* at = input;
	while (*at == '/')
		at++;
	while (*at)
	{
		while (*at && *at != '/')
			at++;
		if (count == 64 || at - input >= (int) sizeof(part))
			return input;
		ends[count++] = at - input;
		while (*at == '/')
			at++;
	}
	if (count < 2 || (input[0] == '.' && (input[1] == '/' || (input[1] == '.' && input[2] == '/'))))
		return input; // (nothing to halve, or a start that is the walk's own)
	const char* const root = ctxt->current_root;
	// (what the walk has so far is only there for a path that goes on from it)
	const bool relative = *input != '/';
	const int root_len = ctxt->current_root_len, path_len = relative ? ctxt->current_path_len : 0;
	const bool follow = ctxt->follow;
	ctxt->follow = true; // (a link as a directory on the way is the walk's to resolve)
	// (the starts that end at ends[low] and before are there, those from ends[high] on are not; the whole path, which
	// has been asked about, is not. The directory of the last part first: a file that is missing, or is a link.)
	int low = -1, high = count - 1, taken = -1;
	for (int middle = high - 1; low < high - 1; middle = (low + high + 1) / 2)
	{
		ctxt->current_root = root;
		ctxt->current_root_len = root_len;
		if (relative)
		{
			ctxt->current_path_len = path_len;
			ctxt->current_path[path_len] = 0;
		}
		memcpy(part, input, ends[middle]);
		part[ends[middle]] = 0;
		if (walk_whole(part, ctxt))
			low = taken = middle;
		else
		{
			high = middle;
			taken = -1;
		}
	}
	if (low >= 0 && taken != low)
	{
		ctxt->current_root = root;
		ctxt->current_root_len = root_len;
		if (relative)
		{
			ctxt->current_path_len = path_len;
			ctxt->current_path[path_len] = 0;
		}
		memcpy(part, input, ends[low]);
		part[ends[low]] = 0;
		if (!walk_whole(part, ctxt))
			low = -1; // (gone in between)
	}
	ctxt->follow = follow;
	if (low < 0)
	{
		ctxt->current_root = root;
		ctxt->current_root_len = root_len;
		if (relative)
		{
			ctxt->current_path_len = path_len;
			ctxt->current_path[path_len] = 0;
		}
		return input;
	}
	at = input + ends[low];
	while (*at == '/')
		at++;
	return at;
}
#endif

#ifdef __aarch64__
struct names_dir
{
	unsigned long long dev, ino, mtime, mtime_nsec; // (ino 0: nothing kept)
	unsigned int count;
	unsigned int hashes[1024];
	char path[224]; // (the directory's own path, as it was listed; empty: too long to keep)
};
static struct names_dir names_dirs[24];
static int names_lock, names_next;

// Is a device the one the root is on? (Its times are then this system's clock's.)
static bool names_own_device(unsigned long long dev)
{
	static unsigned long long own;
	static int known; // 1: yes, -1: it could not be asked
	if (!known)
	{
		stat_t st;
		if (prefix_path_len > 0 && LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, prefix_path, &st, 0) == 0)
		{
			own = st.st_dev;
			known = 1;
		}
		else
			known = -1;
	}
	return known == 1 && dev == own;
}

static unsigned int names_hash(const char* name, bool* ascii)
{
	unsigned int hash = 2166136261u;
	for (const unsigned char* at = (const unsigned char*) name; *at; at++)
	{
		unsigned char c = *at;
		if (c >= 0x80)
			*ascii = false;
		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		hash = (hash ^ c) * 16777619u;
	}
	return hash;
}

// The name a directory has for `name` (the same to a file system that does not tell cases apart), into `stored`:
// 1 found, 0 not there, -1 not answered here (the caller lists the directory itself, as it always did).
static int names_find(const char* dir, const char* name, char* stored, int stored_size)
{
	bool ascii = true;
	const unsigned int wanted = names_hash(name, &ascii);
	if (!ascii)
		return -1;
	const char* inside = (prefix_path_len > 0 && strncmp(dir, prefix_path, prefix_path_len) == 0) ? dir + prefix_path_len : dir;
	if (strncmp(inside, "/proc", 5) == 0 || strncmp(inside, "/sys", 4) == 0 || strncmp(inside, "/dev", 4) == 0)
		return -1;
	stat_t st;
	if (LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, dir, &st, 0) != 0 || st.st_ino == 0)
		return -1;
	if (__atomic_exchange_n(&names_lock, 1, __ATOMIC_ACQUIRE))
		return -1; // (another thread is at it)
	for (int i = 0; i < 24; i++)
	{
		struct names_dir* d = &names_dirs[i];
		if (d->ino != st.st_ino || d->dev != st.st_dev || d->mtime != st.st_mtime || d->mtime_nsec != st.st_mtime_nsec)
			continue;
		int answer = 0;
		for (unsigned int j = 0; j < d->count; j++)
			if (d->hashes[j] == wanted)
			{
				answer = -1; // (a name like it is there: which one, the listing says)
				break;
			}
		__atomic_store_n(&names_lock, 0, __ATOMIC_RELEASE);
		return answer;
	}
	struct { long tv_sec, tv_nsec; } now = { 0, 0 };
	LINUX_SYSCALL(113 /* clock_gettime */, 0 /* CLOCK_REALTIME */, &now);
	// (unchanged for more than a second when it is listed, and on the root's own file system: see names_own_device)
	bool keep = (unsigned long long) now.tv_sec > st.st_mtime + 1 && names_own_device(st.st_dev);
	int fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, dir, LINUX_O_RDONLY | 02000000 /* O_CLOEXEC */);
	if (fd < 0)
	{
		__atomic_store_n(&names_lock, 0, __ATOMIC_RELEASE);
		return -1;
	}
	struct names_dir* d = &names_dirs[names_next];
	names_next = (names_next + 1) % 24;
	d->ino = 0;
	d->count = 0;
	d->path[0] = 0;
	int found = 0;
	char entries[8192];
	long length;
	while ((length = LINUX_SYSCALL(__NR_getdents64, fd, entries, sizeof(entries))) > 0)
		for (long at = 0; at < length; )
		{
			struct linux_dirent64* entry = (struct linux_dirent64*) &entries[at];
			bool plain = true;
			const unsigned int hash = names_hash(entry->d_name, &plain);
			// (a name with other than ASCII in it can be the same as an ASCII one, the Kelvin sign as K: such a
			// directory is listed every time)
			if (!plain || d->count == 1024)
				keep = false;
			else
				d->hashes[d->count++] = hash;
			if (!found && (!plain || hash == wanted) && darling_names_equivalent(entry->d_name, name))
			{
				if ((int) strlen(entry->d_name) < stored_size)
				{
					strcpy(stored, entry->d_name);
					found = 1;
				}
				else
					found = -2;
			}
			at += entry->d_reclen;
		}
	LINUX_SYSCALL(__NR_close, fd);
	if (keep && length == 0)
	{
		d->dev = st.st_dev;
		d->mtime = st.st_mtime;
		d->mtime_nsec = st.st_mtime_nsec;
		d->ino = st.st_ino;
		if (strlen(dir) < sizeof(d->path))
			strcpy(d->path, dir);
	}
	__atomic_store_n(&names_lock, 0, __ATOMIC_RELEASE);
	return found == -2 ? 0 : found;
}

// Is the last name of an absolute path, plainly written, known not to be in its directory? Then the walk's answer
// is the path as written, with its last part unknown, as the walk itself would leave it.
static bool names_absent(const char* input, struct context* ctxt)
{
	if (*input != '/' || ctxt->symlink_depth != 0)
		return false;
	int length = 0, slash = -1;
	for (; input[length]; length++)
		if (input[length] == '/')
		{
			const char* next = input + length + 1;
			if (*next == '/' || *next == 0 || (next[0] == '.' && (next[1] == '/' || next[1] == 0
				|| (next[1] == '.' && (next[2] == '/' || next[2] == 0)))))
				return false;
			slash = length;
		}
	if (slash <= 0 || length > 1000 || strncasecmp_l(input, EXIT_PATH, sizeof(EXIT_PATH) - 1, LC_C_LOCALE) == 0)
		return false;
	char dir[224];
	const int root = ctxt->current_root_len;
	if (root + slash >= (int) sizeof(dir))
		return false;
	memcpy(dir, ctxt->current_root, root);
	memcpy(dir + root, input, slash);
	dir[root + slash] = 0;
	bool ascii = true;
	const unsigned int wanted = names_hash(input + slash + 1, &ascii);
	if (!ascii || __atomic_exchange_n(&names_lock, 1, __ATOMIC_ACQUIRE))
		return false;
	bool absent = false;
	for (int i = 0; i < 24; i++)
	{
		const struct names_dir* d = &names_dirs[i];
		if (d->ino == 0 || strcmp(d->path, dir) != 0)
			continue;
		stat_t st;
		if (LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, dir, &st, 0) == 0 && st.st_ino == d->ino && st.st_dev == d->dev
			&& st.st_mtime == d->mtime && st.st_mtime_nsec == d->mtime_nsec)
		{
			absent = true;
			for (unsigned int j = 0; j < d->count; j++)
				if (d->hashes[j] == wanted)
				{
					absent = false;
					break;
				}
		}
		break;
	}
	__atomic_store_n(&names_lock, 0, __ATOMIC_RELEASE);
	if (!absent)
		return false;
	memcpy(ctxt->current_path, dir, root + slash);
	strcpy(ctxt->current_path + root + slash, input + slash);
	ctxt->current_path_len = root + length;
	ctxt->unknown_component = true;
	return true;
}
#endif

// Is there nothing at an absolute path of Linux's?
static bool host_lacks(const char* path)
{
	stat_t st;
	#ifdef __NR_newfstatat
		return LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, path, &st, 0) == -LINUX_ENOENT;
	#else
		return LINUX_SYSCALL(__NR_fstatat64, LINUX_AT_FDCWD, path, &st, 0) == -LINUX_ENOENT;
	#endif
}

static int vchroot_run(const char* input_path, struct context* ctxt)
{
	if (ctxt->symlink_depth > MAX_SYMLINK_DEPTH)
		return -LINUX_ELOOP;

#ifdef __aarch64__
	bool walk_again = false;
	if (!ctxt->unknown_component)
	{
		if (names_absent(input_path, ctxt))
			return 0;
		if (walk_whole(input_path, ctxt))
			return 0;
		input_path = walk_ahead(input_path, ctxt);
	}
#endif

	if (*input_path == '/')
	{
		strcpy(ctxt->current_path, ctxt->current_root);
		ctxt->current_path_len = strlen(ctxt->current_path);
		input_path++;
	}

	const char* end;
	while (next_component(input_path, &end))
	{
		const unsigned int len = end - input_path;

		if ((len == 1 && input_path[0] == '.') || len == 0) // . or nothing (//)
		{
			// nothing to do
#ifdef __aarch64__
			walk_again = len == 1;
#endif
		}
		else
		{
			// append /
			ctxt->current_path[ctxt->current_path_len++] = '/';
			ctxt->current_path[ctxt->current_path_len] = '\0';

			if (len == 2 && input_path[0] == '.' && input_path[1] == '.') // ..
			{
				// ".." of a component that does not exist is no directory: a Mac's lookup fails there (ENOENT), it
				// does not take the name back off the path. Taken off, "missing/.." named the directory above, and
				// an LLVM tool's response-file check ("@loader_path/../../.." in SwiftPM's link of a test bundle, which
				// is a file only if one exists there) opened that directory and failed the link: "Is a directory".
				if (ctxt->unknown_component)
					return -LINUX_ENOENT;
#ifdef __aarch64__
				walk_again = true;
#endif
				// Returning back into the vchrooted area
				if (ctxt->current_path_len <= 1)
				{
					strcpy(ctxt->current_path, prefix_path);
					strcat(ctxt->current_path, EXIT_PATH);
					ctxt->current_path_len = prefix_path_len + sizeof(EXIT_PATH);

					ctxt->current_path[ctxt->current_path_len-1] = '/';
					ctxt->current_path[ctxt->current_path_len] = '\0';

					ctxt->current_root = prefix_path;
					ctxt->current_root_len = prefix_path_len;
				}

				// current_path always ends with a slash
				// p points before the last /
				char* p = ctxt->current_path + ctxt->current_path_len - 2;

				while (true)
				{
					if (*p == '/')
					{
						*p = '\0';
						ctxt->current_path_len = p - ctxt->current_path;

						// We cannot exit current_root via ..
						if (ctxt->current_path_len < ctxt->current_root_len)
						{
							// Post-pop safety clamp: if popping a path component
							// left the path shallower than current_root, clamp back to current_root
							// rather than failing with -LINUX_ENOENT (which broke cd .. from root).
							strcpy(ctxt->current_path, ctxt->current_root);
							ctxt->current_path_len = ctxt->current_root_len;
						}
						break;
					}
					p--;
				}
			}
			else
			{
				if (len + ctxt->current_path_len + 2 > sizeof(ctxt->current_path))
					return -LINUX_ENOENT;
				
				// Append the component
				const int prevlen = ctxt->current_path_len;

				memcpy(ctxt->current_path + ctxt->current_path_len, input_path, len);
				ctxt->current_path_len += len;
				ctxt->current_path[ctxt->current_path_len] = '\0';

				// Only analyze the last path component if we haven't had an unresolvent ENOENT before
				if (!ctxt->unknown_component)
				{
					stat_t st;
					// struct linux_stat has the stat64 layout on i386, so
					// prefer lstat64 there; the older lstat fills a smaller
					// struct and st_mode would be read from the wrong offset.
					#if defined(__NR_lstat64)
						int status = LINUX_SYSCALL(__NR_lstat64, ctxt->current_path, &st);
					#elif defined(__NR_lstat)
						int status = LINUX_SYSCALL(__NR_lstat, ctxt->current_path, &st);
					#else
						#if __NR_newfstatat
							int status = LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, ctxt->current_path, &st, LINUX_AT_SYMLINK_NOFOLLOW);
						#else
							int status = LINUX_SYSCALL(__NR_fstatat64, LINUX_AT_FDCWD, ctxt->current_path, &st, LINUX_AT_SYMLINK_NOFOLLOW);
						#endif
					#endif

					if (icase_enabled && status == -LINUX_ENOENT)
					{
						// Look for a name that is the same to a case- and normalization-insensitive file system, as
						// APFS is (see name_equivalence.c)

						// Examine the directory above
						ctxt->current_path[prevlen-1] = '\0';
#ifdef __aarch64__
						char names_stored[256];
						int names_found = names_find((prevlen > 1) ? ctxt->current_path : "/", ctxt->current_path + prevlen, names_stored, sizeof(names_stored));
						if (names_found >= 0)
						{
							const int stored_len = names_found ? strlen(names_stored) : 0;
							ctxt->current_path[prevlen-1] = '/';
							if (names_found && prevlen + stored_len + 2 <= sizeof(ctxt->current_path))
							{
								strcpy(ctxt->current_path + prevlen, names_stored);
								ctxt->current_path_len = prevlen + stored_len;
							}
							else
								ctxt->unknown_component = true;
							goto names_done;
						}
#endif
						
						#if defined(__NR_open)
							int dfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, (prevlen > 1) ? ctxt->current_path : "/", LINUX_O_RDONLY, 0);
						#else
							int dfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, (prevlen > 1) ? ctxt->current_path : "/", LINUX_O_RDONLY);
						#endif
						char dirents[4096]; // buffer space for struct linux_dirent64 entries
						int len;

						if (dfd < 0)
						{
							ctxt->unknown_component = true;
							goto done_getdents;
						}
						
						// Get a batch of directory entries
						while ((len = LINUX_SYSCALL(__NR_getdents64, dfd, dirents, sizeof(dirents))) > 0)
						{
							int pos = 0;

							// Iterate through directory entries
							while (pos < len)
							{
								struct linux_dirent64* de = (struct linux_dirent64*) &dirents[pos];
								if (darling_names_equivalent(de->d_name, ctxt->current_path + prevlen))
								{
									// Use the name as stored and be done with it. Canonically equivalent names can
									// differ in length.
									const int stored_len = strlen(de->d_name);
									if (prevlen + stored_len + 2 <= sizeof(ctxt->current_path))
									{
										strcpy(ctxt->current_path + prevlen, de->d_name);
										ctxt->current_path_len = prevlen + stored_len;
										goto done_getdents;
									}
								}
								pos += de->d_reclen;
							}
						}
						ctxt->unknown_component = true;
done_getdents:
						// Restore the / we removed a few lines above
						ctxt->current_path[prevlen-1] = '/';
						LINUX_SYSCALL(__NR_close, dfd);
#ifdef __aarch64__
names_done: ;
#endif
					}
					else if (status == 0 && (st.st_mode & LINUX_S_IFMT) == LINUX_S_IFLNK)
					{
						// Follow symlink if follow is true or if we haven't reached the end of the input path yet
						if (ctxt->follow || *end)
						{
							char link[512];
							int rv;

							#if defined(__NR_readlink)
								rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, ctxt->current_path, link, sizeof(link) - 1);
							#else
								rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, ctxt->current_path, link, sizeof(link) - 1);
							#endif

							if (rv < 0)
								return rv;

							link[rv] = '\0';

							// https://github.com/darlinghq/darling/issues/916
							// Special procfs hack due to the presence of broken symlinks in /proc/xxx/fd/ used to
							// point to sockets, pipes or anonymous inodes.
							if (strncmp(ctxt->current_path, "/proc", 5) == 0)
							{
								if (strchr(link, ':') != 0)
								{
									goto ignore_symlink;
								}
							}

							// Remove the last component (because it will be substituted with symlink contents)
							if (link[0] != '/') // Only bother to do that if we know that the symlink is not absolute
							{
								ctxt->current_path_len = prevlen - 1; // kill the last slash as well
								ctxt->current_path[ctxt->current_path_len] = '\0';
							}

							// Symbolic link resolution
							const bool orig_follow = ctxt->follow;

							ctxt->follow = true;
							ctxt->symlink_depth++;

							// resolve absolute symlinks within the prefix
							//
							// however, DON'T resolve `/proc` symlinks within the prefix.
							// anything under `/proc` is from Linux's `/proc` since we bind-mount it, so we can special-case them because we want those to be Linux-root relative.
							// see https://github.com/darlinghq/darling/issues/1052 for the issue this works around.
							//
							// symlinks found after leaving the prefix through /Volumes/SystemRoot
							// (current_root is empty) are host symlinks, so they stay relative
							// to the host root (e.g. /etc/resolv.conf -> /run/...).
							if (link[0] == '/' && ctxt->current_root_len > 0 && !(strncmp(link, "/proc/", 6) == 0 || (rv == 5 && strncmp(link, "/proc", 5) == 0))) {
								ctxt->current_root = prefix_path;
								ctxt->current_root_len = prefix_path_len;
							}
							// x86Sim: ... except one whose target is itself a /Volumes/SystemRoot path: a Darwin program
							// wrote it (the host root never has a /Volumes/SystemRoot), e.g. an app's absolute symlink in
							// its data container, which lives under /Volumes/SystemRoot/<repo>/var/<device>. Resolved as
							// the program sees it (through the prefix, which leaves to the real root again); as a host
							// path it was ENOENT (FileManager.createSymbolicLink(at:withDestinationURL:) then unreadable).
							else if (link[0] == '/' && ctxt->current_root_len == 0 &&
								strncasecmp_l(link, EXIT_PATH, sizeof(EXIT_PATH) - 1, LC_C_LOCALE) == 0 &&
								(link[sizeof(EXIT_PATH) - 1] == '/' || link[sizeof(EXIT_PATH) - 1] == '\0')) {
								ctxt->current_root = prefix_path;
								ctxt->current_root_len = prefix_path_len;
							}
							// ... and one whose target Linux doesn't have but the prefix does: a Darwin program wrote it into
							// a directory of Linux's, with its own path for the target. Bazel's bazel-out and bazel-bin in a
							// checkout under /Volumes/SystemRoot are such links, to /Users/<name>/Library/Caches/bazel/...
							else if (link[0] == '/' && ctxt->current_root_len == 0 && strncmp(link, "/proc", 5) != 0 &&
								host_lacks(link)) {
								ctxt->current_root = prefix_path;
								ctxt->current_root_len = prefix_path_len;
								rv = vchroot_run(link, ctxt);
								if (rv == 0 && !ctxt->unknown_component)
									goto link_followed;
								ctxt->current_root = "";
								ctxt->current_root_len = 0;
								ctxt->unknown_component = false;
							}

							rv = vchroot_run(link, ctxt);
link_followed:
#ifdef __aarch64__
							walk_again = true;
#endif

							ctxt->symlink_depth--;
							ctxt->follow = orig_follow;

							if (rv != 0)
								return rv;
						}
					}
				}

ignore_symlink:

				if (ctxt->current_root_len > 0 && ctxt->current_path_len - ctxt->current_root_len == sizeof(EXIT_PATH)-1)
				{
					if (strncasecmp_l(ctxt->current_path + ctxt->current_root_len, EXIT_PATH, sizeof(EXIT_PATH) - 1, LC_C_LOCALE) == 0)
					{
						// Switch to the real system root
						ctxt->current_path[0] = '\0';
						ctxt->current_path_len = 0;
						ctxt->current_root = "";
						ctxt->current_root_len = 0;
					}
				}
			}
		}

		// Move on to the next component
		input_path = end;
		while (*input_path == '/')
			input_path++;
#ifdef __aarch64__
		if (walk_again && *input_path && !ctxt->unknown_component)
		{
			walk_again = false;
			if (walk_whole(input_path, ctxt))
				return 0;
			input_path = walk_ahead(input_path, ctxt);
		}
#endif
	}

	return 0;
}

static bool next_component(const char* from, const char** end)
{
	const char* pos = from;
	while (*pos != '/' && *pos)
		pos++;
	*end = pos;
	return *from;
}

int vchroot_fdpath(struct vchroot_fdpath_args* args)
{
#ifndef TEST
	if (prefix_path_len == -1)
		init_vchroot_path();
#endif

	char buf[50];
	char link[4096];

	__simple_sprintf(buf, "/proc/self/fd/%d", args->fd);

	#if defined(__NR_readlink)
		int rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, link, sizeof(link) - 1);
	#else
		int rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, link, sizeof(link) - 1);
	#endif
	if (rv < 0)
		return rv;

	// readlink does not report truncation separately. Never return a partial
	// path as a valid guest path when the input buffer may have filled.
	if ((unsigned int)rv >= sizeof(link) - 1)
		return -LINUX_ENAMETOOLONG;
	link[rv] = '\0';

	if (rv >= prefix_path_len && strncmp(link, prefix_path, prefix_path_len) == 0 &&
		(link[prefix_path_len] == '\0' || link[prefix_path_len] == '/'))
	{
		const char* guest_path = link + prefix_path_len;
		if (*guest_path == '\0')
			guest_path = "/";
		if (args->maxlen < strlen(guest_path) + 1)
			return -LINUX_ENAMETOOLONG;
		strcpy(args->path, guest_path);
	}
	else
	{
		if (args->maxlen < sizeof(EXIT_PATH) + rv)
			return -LINUX_ENAMETOOLONG;

		memcpy(args->path, EXIT_PATH, sizeof(EXIT_PATH) - 1);
		memcpy(args->path + sizeof(EXIT_PATH) - 1, link, rv+1);
	}

	return 0;
}

int vchroot_unexpand(struct vchroot_unexpand_args* args)
{
	if (memcmp(args->path, prefix_path, prefix_path_len) == 0)
	{
		int bytes = strlen(args->path + prefix_path_len) + 1;
		memmove(args->path, args->path + prefix_path_len, bytes);

		if (args->path[0] == '\0')
			strcpy(args->path, "/");
	}
	else
	{
		int bytes = strlen(args->path) + 1;
		memmove(args->path + sizeof(EXIT_PATH) - 1, args->path, bytes);
		memcpy(args->path, EXIT_PATH, sizeof(EXIT_PATH) - 1);
	}

	return 0;
}

#ifdef TEST
int main(int argc, const char** argv)
{
	if (argc != 3)
	{
		printf("Usage: vchroot_expand <vchroot_dir> <path_to_expand>\n");
		return 1;
	}

	int dfd = open(argv[1], O_RDONLY | O_DIRECTORY);
	__darling_vchroot(dfd);
	close(dfd);

	if (getenv("ICASE"))
		icase_enabled = true;

	struct vchroot_expand_args args;
	args.dfd = -100;
	strcpy(args.path, argv[2]);

	int rv = vchroot_expand(&args);
	printf("vchroot_expand() rv = %d\n", rv);
	printf("-> path = %s\n", args.path);

	if (rv == 0)
	{
		int fd = open(args.path, O_RDONLY);
		struct vchroot_fdpath_args fdpath_args;
		char buf[4096];

		fdpath_args.path = buf;
		fdpath_args.maxlen = sizeof(buf);
		fdpath_args.fd = fd;

		rv = vchroot_fdpath(&fdpath_args);

		printf("vchroot_fdpath() rv = %d\n", rv);
		if (rv >= 0)
			printf("-> path = %s\n", buf);

		close(fd);
	}
	
	return 0;
}
#endif
