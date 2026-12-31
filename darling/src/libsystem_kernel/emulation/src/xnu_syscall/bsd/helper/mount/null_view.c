// Self-contained but for system calls, so that it can also be built into a host-side unit test.
#include <darling/emulation/xnu_syscall/bsd/helper/mount/null_view.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

extern __SIZE_TYPE__ strlen(const char* s);
extern int strcmp(const char* a, const char* b);
extern int strncmp(const char* a, const char* b, __SIZE_TYPE__ n);
extern void* memcpy(void* dst, const void* src, __SIZE_TYPE__ n);

// (the newer calls have the same numbers everywhere)
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_mount_setattr
#define __NR_mount_setattr 442
#endif

enum {
	AT_CWD = -100, AT_EMPTY = 0x1000,
	PATH = 010000000, CLOEXEC = 02000000,
#if defined(__aarch64__) || defined(__arm__)
	DIRECTORY = 040000,
#else
	DIRECTORY = 0200000,
#endif
	RESOLVE_NO_MAGICLINKS = 2, RESOLVE_NO_SYMLINKS = 4,
	STATX_INO = 0x100, STATX_MNT_ID = 0x1000,
	ATTR_MOUNT_ROOT = 0x2000,
	SET_STRING = 1, CREATE = 6,
	RDONLY = 1, NOSUID = 2, NODEV = 4,
	MOVE_FROM_EMPTY = 4, MOVE_TO_EMPTY = 0x40,
	DETACH = 2, UMOUNT_NOFOLLOW = 8,
	LOCK_EXCLUSIVE = 2, LOCK_NOWAIT = 4,
	E_PERM = 1, E_INTR = 4, E_AGAIN = 11, E_NOMEM = 12, E_BUSY = 16, E_NOTDIR = 20, E_INVAL = 22, E_NOSPC = 28, E_NAMETOOLONG = 36, E_NOTEMPTY = 39,
};

// How many there may be at once: of one user, and of all. (Each lasts as long as its app runs.)
enum { MOST_OF_ONE_USER = 32, MOST = 64 };

struct statx_part // the start of Linux' struct statx, the same everywhere
{
	unsigned int mask, block_size;
	unsigned long long attributes;
	unsigned int links, uid, gid;
	unsigned short mode, unused;
	unsigned long long inode, size, blocks, attributes_mask;
	char times[64];
	unsigned int rdev_major, rdev_minor, dev_major, dev_minor;
	unsigned long long mount;
	char rest[104];
};

struct open_how { unsigned long long flags, mode, resolve; };
struct mount_attributes { unsigned long long set, clear, propagation, user_namespace; };

static void shut(long fd)
{
	if (fd >= 0)
		LINUX_SYSCALL(__NR_close, fd);
}

static long look_at(long fd, struct statx_part* about)
{
	return LINUX_SYSCALL(__NR_statx, fd, "", AT_EMPTY, 0x7ff /* the basic ones */ | STATX_MNT_ID, about);
}

// opens `path`, from the folder `at` on, if no component of it is a link
static long open_plainly(long at, const char* path, unsigned long long flags)
{
	struct open_how how = { flags | CLOEXEC, 0, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
	return LINUX_SYSCALL(__NR_openat2, at, path, &how, sizeof(how));
}

// ---- the mount table

struct table { char* text; size_t length, capacity; };

struct mount_line { unsigned long long id, parent; char* device; char* on; char* options; int shared; char* type; char* source; };

static void table_free(struct table* table)
{
	if (table->text != NULL)
		LINUX_SYSCALL(__NR_munmap, table->text, table->capacity);
	table->text = NULL;
}

static long table_read(struct table* table)
{
	size_t capacity = 65536;
	long fd = LINUX_SYSCALL(__NR_openat, AT_CWD, "/proc/self/mountinfo", CLOEXEC, 0);
	if (fd < 0)
		return fd;

	for (;; capacity *= 2) // (again from the start when it didn't fit: a table read in one go is of one moment)
	{
		long got = 0;
		table->text = (char*) LINUX_SYSCALL(__NR_mmap, 0, capacity, 3 /* read, write */, 0x22 /* private, anonymous */, -1, 0);
		if ((unsigned long) table->text > -4096ul)
		{
			table->text = NULL;
			shut(fd);
			return -E_NOMEM;
		}
		table->capacity = capacity;
		table->length = 0;
		while (table->length < capacity - 1)
		{
			got = LINUX_SYSCALL(__NR_read, fd, table->text + table->length, capacity - 1 - table->length);
			if (got == -E_INTR)
				continue;
			if (got <= 0)
				break;
			table->length += got;
		}
		if (got == 0 && table->length < capacity - 1)
			break;
		table_free(table);
		if (got < 0 || capacity > (1 << 26))
		{
			shut(fd);
			return got < 0 ? got : -E_NOMEM;
		}
		LINUX_SYSCALL(__NR_lseek, fd, 0, 0);
	}
	table->text[table->length] = 0;
	shut(fd);
	return 0;
}

// ends the field at **cursor and steps over it
static char* field(char** cursor)
{
	char* start = *cursor;
	char* end = start;
	while (*end && *end != ' ')
		end++;
	*cursor = *end ? end + 1 : end;
	*end = 0;
	return start;
}

// (\040 for a space, and so on)
static char* unescape(char* text)
{
	char* out = text;
	for (const char* in = text; *in; )
		if (in[0] == '\\' && in[1] >= '0' && in[1] <= '3' && in[2] >= '0' && in[2] <= '7' && in[3] >= '0' && in[3] <= '7')
		{
			*out++ = (char) ((in[1] - '0') << 6 | (in[2] - '0') << 3 | (in[3] - '0'));
			in += 4;
		}
		else
			*out++ = *in++;
	*out = 0;
	return text;
}

// The next line, taken apart in place: a table is gone through once.
static int table_next(char** at, struct mount_line* mount)
{
	char* line = *at;
	char* end = line;
	const char* after;

	if (*line == 0)
		return 0;
	while (*end && *end != '\n')
		end++;
	*at = *end ? end + 1 : end;
	*end = 0;

	mount->id = __simple_atoi(field(&line), &after);
	mount->parent = __simple_atoi(field(&line), &after);
	mount->device = field(&line);
	field(&line); // the root of the mount in its file system
	mount->on = unescape(field(&line));
	mount->options = field(&line);
	mount->shared = 0;
	for (char* mark = field(&line); *mark && strcmp(mark, "-") != 0; mark = field(&line))
		if (strncmp(mark, "shared:", 7) == 0)
			mount->shared = 1;
	mount->type = field(&line);
	mount->source = unescape(field(&line));
	return 1;
}

// ---- what a null view is

#define SOURCE "nullfs:"

static int is_uuid(const char* name)
{
	for (int i = 0; i < 36; i++)
	{
		char c = name[i];
		if (i == 8 || i == 13 || i == 18 || i == 23 ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')))
			return 0;
	}
	return name[36] == 0;
}

// the length of <...>/T/AppTranslocation, if `path` is <...>/T/AppTranslocation/<UUID>; or 0
static size_t folder_of_views(const char* path)
{
	static const char in[] = "/T/AppTranslocation";
	size_t length = strlen(path);
	size_t folder = length - 37;

	if (path[0] != '/' || length < 37 + sizeof(in) || path[folder] != '/' || !is_uuid(path + folder + 1))
		return 0;
	return strncmp(path + folder - (sizeof(in) - 1), in, sizeof(in) - 1) == 0 ? folder : 0;
}

int null_view_is(const char* on, const char* type, const char* source, const char* options, unsigned int* owner, const char** from)
{
	const char* after;

	if (strncmp(source, SOURCE, sizeof(SOURCE) - 1) != 0 || strcmp(type, "tmpfs") != 0
		|| strncmp(options, "ro,nosuid,nodev", 15) != 0 || !folder_of_views(on))
		return 0;
	source += sizeof(SOURCE) - 1;
	if (*source < '0' || *source > '9')
		return 0;
	*owner = (unsigned int) __simple_atoi(source, &after);
	if (after[0] != ':' || after[1] != '/')
		return 0;
	*from = after + 1;
	return 1;
}

static int line_is_view(const struct mount_line* mount, unsigned int* owner)
{
	const char* from;
	return null_view_is(mount->on, mount->type, mount->source, mount->options, owner, &from);
}

// ---- making and taking away

// One at a time in all processes with these mounts: a lock on their namespace itself, so that no file is left behind. Linux
// drops it with its last descriptor, when the process ends at the latest. Nobody waits longer than two seconds.
static long views_lock(void)
{
	struct { long seconds, nanoseconds; } pause = { 0, 10000000 };
	long fd = LINUX_SYSCALL(__NR_openat, AT_CWD, "/proc/self/ns/mnt", CLOEXEC, 0);
	if (fd < 0)
		return fd;
	for (int i = 0; i < 200; i++)
	{
		long ret = LINUX_SYSCALL(__NR_flock, fd, LOCK_EXCLUSIVE | LOCK_NOWAIT);
		if (ret == 0)
			return fd;
		if (ret != -E_AGAIN && ret != -E_INTR)
		{
			shut(fd);
			return ret;
		}
		LINUX_SYSCALL(__NR_nanosleep, &pause, 0);
	}
	shut(fd);
	return -E_BUSY;
}

static void views_unlock(long fd)
{
	LINUX_SYSCALL(__NR_flock, fd, 8 /* LOCK_UN: also for a child that was forked meanwhile and has the descriptor too */);
	shut(fd);
}

// The folder to mount on, opened again by its name (without links) and looked at: the same one as `fd`, the user's, empty,
// nothing mounted on it, and in a folder of the user's where views belong. Its descriptor, or an error.
static long open_target(int fd, unsigned int owner, struct statx_part* about)
{
	char name[64], path[4096];
	char entries[1024] __attribute__((aligned(8)));
	struct statx_part given, folder;
	long parent, target = -1, ret;
	size_t length;

	__simple_sprintf(name, "/proc/self/fd/%d", fd);
	ret = LINUX_SYSCALL(__NR_readlinkat, AT_CWD, name, path, sizeof(path) - 1);
	if (ret < 0)
		return ret;
	path[ret] = 0;
	length = folder_of_views(path);
	if (length == 0)
		return -E_PERM;
	path[length] = 0;

	parent = open_plainly(AT_CWD, path, DIRECTORY);
	if (parent < 0)
		return parent;
	ret = look_at(parent, &folder);
	if (ret == 0 && folder.uid != owner)
		ret = -E_PERM;
	if (ret == 0)
		ret = target = open_plainly(parent, path + length + 1, DIRECTORY);
	if (ret >= 0)
		ret = look_at(target, about);
	if (ret == 0)
		ret = look_at(fd, &given);
	if (ret == 0)
	{
		if (about->inode != given.inode || about->mount != given.mount || about->dev_major != given.dev_major || about->dev_minor != given.dev_minor)
			ret = -E_PERM; // (another folder has that name by now)
		else if (about->uid != owner)
			ret = -E_PERM;
		else if (!(about->mask & STATX_MNT_ID))
			ret = -E_INVAL;
		else if (about->attributes & ATTR_MOUNT_ROOT)
			ret = -E_BUSY;
	}
	while (ret == 0)
	{
		long got = LINUX_SYSCALL(__NR_getdents64, target, entries, sizeof(entries));
		if (got <= 0)
		{
			ret = got;
			break;
		}
		for (long at = 0; at < got && ret == 0; at += *(unsigned short*) (entries + at + 16))
		{
			const char* entry = entries + at + 19;
			if (strcmp(entry, ".") != 0 && strcmp(entry, "..") != 0)
				ret = -E_NOTEMPTY;
		}
	}
	shut(parent);
	if (ret < 0)
	{
		shut(target);
		return ret;
	}
	return target;
}

// May there be one more on the mount `target`? Counted in the table itself.
static long room_for_one(unsigned long long target, unsigned int owner)
{
	struct table table = { 0 };
	struct mount_line mount;
	int all = 0, own = 0, shared = -1;
	char* at;
	long ret = table_read(&table);

	if (ret < 0)
		return ret;
	at = table.text;
	while (table_next(&at, &mount))
	{
		unsigned int whose;
		if (mount.id == target)
			shared = mount.shared;
		if (line_is_view(&mount, &whose))
		{
			all++;
			own += whose == owner;
		}
	}
	table_free(&table);
	if (shared != 0) // (it would appear outside macOS' own mounts too)
		return -E_PERM;
	return all >= MOST || own >= MOST_OF_ONE_USER ? -E_NOSPC : 0;
}

// the mounts are macOS' own, not those of the container's first process
static long mounts_are_our_own(long lock)
{
	struct statx_part here, there;
	long first = LINUX_SYSCALL(__NR_openat, AT_CWD, "/proc/1/ns/mnt", CLOEXEC, 0);
	long ret = first;

	if (ret >= 0)
		ret = look_at(first, &there);
	if (ret == 0)
		ret = look_at(lock, &here);
	shut(first);
	if (ret == 0 && here.inode == there.inode)
		ret = -E_PERM;
	return ret;
}

static long set_option(long context, const char* name, const char* value)
{
	return LINUX_SYSCALL(__NR_fsconfig, context, SET_STRING, name, value, 0);
}

// The view, not mounted anywhere yet: nobody else sees it, and it ends with its descriptor. Read-only, nosuid and nodev, both
// parts of it, before it is put anywhere.
static long build(int source, const char* from, unsigned int owner, unsigned int group)
{
	const struct mount_attributes only_to_read = { RDONLY | NOSUID | NODEV, 0, 0, 0 };
	const char* name = from;
	char text[256], place[260];
	long context, view = -1, app = -1, folder, ret;

	for (const char* p = from; *p; p++)
		if (*p == '/')
			name = p + 1;
	if (from[0] != '/' || *name == 0 || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
		return -E_INVAL;
	if (strlen(from) + sizeof(SOURCE) + 11 > sizeof(text)) // (Linux takes no longer one)
		return -E_NAMETOOLONG;
	__simple_sprintf(place, "d/%s", name);

	ret = context = LINUX_SYSCALL(__NR_fsopen, "tmpfs", 1 /* close on exec */);
	if (ret < 0)
		return ret;
	__simple_sprintf(text, SOURCE "%u:%s", owner, from);
	ret = set_option(context, "source", text);
	if (ret == 0)
		ret = set_option(context, "size", "4096");
	if (ret == 0)
		ret = set_option(context, "nr_inodes", "8");
	if (ret == 0)
		ret = set_option(context, "mode", "0755");
	__simple_sprintf(text, "%u", owner);
	if (ret == 0)
		ret = set_option(context, "uid", text);
	__simple_sprintf(text, "%u", group);
	if (ret == 0)
		ret = set_option(context, "gid", text);
	if (ret == 0)
		ret = LINUX_SYSCALL(__NR_fsconfig, context, CREATE, 0, 0, 0);
	if (ret == 0)
		ret = view = LINUX_SYSCALL(__NR_fsmount, context, 1 /* close on exec */, NOSUID | NODEV);
	if (ret >= 0)
		ret = LINUX_SYSCALL(__NR_mkdirat, view, "d", 0755);
	if (ret == 0)
		ret = LINUX_SYSCALL(__NR_mkdirat, view, place, 0755);
	for (int i = 0; ret == 0 && i < 2; i++)
	{
		ret = folder = LINUX_SYSCALL(__NR_openat, view, i ? "." : "d", DIRECTORY | CLOEXEC, 0);
		if (ret >= 0)
			ret = LINUX_SYSCALL(__NR_fchmod, folder, 0555);
		shut(folder);
	}

	// (without AT_RECURSIVE: what is mounted below the app's folder doesn't come along)
	if (ret == 0)
		ret = app = LINUX_SYSCALL(__NR_open_tree, source, "", 1 /* a copy */ | CLOEXEC | AT_EMPTY);
	if (ret >= 0)
		ret = LINUX_SYSCALL(__NR_mount_setattr, app, "", AT_EMPTY, &only_to_read, sizeof(only_to_read));
	if (ret == 0)
		ret = LINUX_SYSCALL(__NR_move_mount, app, "", view, place, MOVE_FROM_EMPTY);
	if (ret == 0)
		ret = LINUX_SYSCALL(__NR_mount_setattr, view, "", AT_EMPTY, &only_to_read, sizeof(only_to_read));
	shut(app);
	shut(context);
	if (ret < 0)
	{
		shut(view);
		return ret;
	}
	return view;
}

long null_view_make(int source_fd, const char* from, int target_fd, unsigned int owner)
{
	struct statx_part source, about;
	long lock, view = -1, target = -1, ret;

	ret = look_at(target_fd, &about);
	if (ret == 0)
		ret = look_at(source_fd, &source);
	if (ret < 0)
		return ret;
	if ((source.mode & 0170000) != 0040000)
		return -E_NOTDIR;
	// (its contents can be used: search it as the caller)
	ret = LINUX_SYSCALL(__NR_faccessat2, source_fd, ".", 5 /* read, search */, 0x200 /* AT_EACCESS: as files are opened */);
	if (ret < 0)
		return ret;

	lock = views_lock();
	if (lock < 0)
		return lock;
	ret = mounts_are_our_own(lock);
	if (ret == 0)
		ret = target = open_target(target_fd, owner, &about);
	if (ret >= 0)
		ret = room_for_one(about.mount, owner);
	if (ret == 0)
		ret = view = build(source_fd, from, owner, about.gid);
	if (ret >= 0) // (all of it appears here, in one step)
		ret = LINUX_SYSCALL(__NR_move_mount, view, "", target, "", MOVE_FROM_EMPTY | MOVE_TO_EMPTY);
	shut(view);
	shut(target);
	views_unlock(lock);
	return ret;
}

long null_view_unmount(const char* on, int force, unsigned int user)
{
	struct table table = { 0 };
	struct mount_line mount;
	struct statx_part about;
	char folder[4096], path[4400], app[1024];
	unsigned int owner = 0;
	int found = 0;
	char* at;
	long lock, parent = -1, root, ret;
	size_t length = folder_of_views(on);

	if (length == 0 || length >= sizeof(folder))
		return 1;
	memcpy(folder, on, length);
	folder[length] = 0;

	lock = views_lock();
	if (lock < 0)
		return lock;

	// The folder it is in stays the same from here on, whatever becomes of its name; and nobody can rename or remove a folder
	// that something is mounted on. So what is looked at is what is taken away.
	ret = parent = open_plainly(AT_CWD, folder, PATH | DIRECTORY);
	if (ret >= 0)
		ret = root = open_plainly(parent, on + length + 1, PATH | DIRECTORY);
	if (ret >= 0)
	{
		ret = look_at(root, &about);
		shut(root);
	}
	if (ret == 0)
		ret = table_read(&table);
	app[0] = 0;
	if (ret == 0)
	{
		at = table.text;
		while (table_next(&at, &mount))
		{
			if (mount.id == about.mount && line_is_view(&mount, &owner))
				found = 1;
			else if (mount.parent == about.mount && found)
			{
				const char* name = mount.on;
				for (const char* p = mount.on; *p; p++)
					if (*p == '/')
						name = p + 1;
				if (strlen(name) < sizeof(app))
					memcpy(app, name, strlen(name) + 1);
			}
		}
		table_free(&table);
		if (!found)
			ret = 1;
		else if (user != 0 && user != owner)
			ret = -E_PERM;
	}

	if (ret == 0 && app[0]) // (busy if a program of it still runs)
	{
		__simple_sprintf(path, "/proc/self/fd/%d/%s/d/%s", (int) parent, on + length + 1, app);
		ret = LINUX_SYSCALL(__NR_umount2, path, UMOUNT_NOFOLLOW | (force ? DETACH : 0));
	}
	if (ret == 0)
	{
		__simple_sprintf(path, "/proc/self/fd/%d/%s", (int) parent, on + length + 1);
		ret = LINUX_SYSCALL(__NR_umount2, path, UMOUNT_NOFOLLOW);
		if (ret == -E_BUSY) // (somebody still looks at the empty rest: it goes when they are done)
			ret = LINUX_SYSCALL(__NR_umount2, path, UMOUNT_NOFOLLOW | DETACH);
	}
	shut(parent);
	views_unlock(lock);
	return ret;
}

// whether something is mounted in a view here: <view>/d/<app>
static int is_in_view(char* on)
{
	int inside = 0;
	for (char* p = on; *p && !inside; p++)
		if (strncmp(p, "/d/", 3) == 0)
		{
			*p = 0;
			inside = folder_of_views(on) != 0;
			*p = '/';
		}
	return inside;
}

int null_view_shows(const char* volume)
{
	struct mount_line mount;
	char device[32] = "";
	int shown = 0;

	for (int pass = 0; pass < 2 && !shown; pass++)
	{
		struct table table = { 0 };
		char* at;
		if (table_read(&table) < 0)
			return 0;
		at = table.text;
		while (table_next(&at, &mount))
		{
			if (pass == 0 && strcmp(mount.on, volume) == 0 && strlen(mount.device) < sizeof(device))
				memcpy(device, mount.device, strlen(mount.device) + 1); // (the last one is on top)
			else if (pass == 1 && strcmp(mount.device, device) == 0 && is_in_view(mount.on))
				shown = 1;
		}
		table_free(&table);
	}
	return shown;
}
