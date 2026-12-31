// Self-contained but for system calls, so that it can also be built into a host-side unit test.
#include <darling/emulation/xnu_syscall/bsd/helper/mount/mount_holders.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

// (the newer calls have the same numbers everywhere)
#ifndef __NR_move_mount
#define __NR_move_mount 429
#endif
#ifndef __NR_fsopen
#define __NR_fsopen 430
#define __NR_fsconfig 431
#define __NR_fsmount 432
#endif

enum {
	AT_CWD = -100, AT_NO_FOLLOW = 0x100, AT_NO_AUTOMOUNT = 0x800, AT_EMPTY = 0x1000, AT_DONT_SYNC = 0x4000,
	RDONLY = 0, CLOEXEC = 02000000,
#if defined(__aarch64__) || defined(__arm__)
	DIRECTORY = 040000, NO_LINK = 0100000,
#else
	DIRECTORY = 0200000, NO_LINK = 0400000,
#endif
	STATX_MNT_ID = 0x1000, ATTR_MOUNT_ROOT = 0x2000,
	MOVE_FROM_EMPTY = 4, MOVE_TO_EMPTY = 0x40, DETACH = 2,
	SET_STRING = 1, CREATE = 6, COVER = 0xf /* read-only, no set-user-ID, devices or programs */,
	ONLY_A_PLACE = 010000000 /* O_PATH */, KIND = 0170000, LINK = 0120000,
	E_PERM = 1, E_INTR = 4, E_ACCES = 13, E_BUSY = 16, E_INVAL = 22, E_NOTTY = 25,
};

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

struct volume { unsigned int major, minor; unsigned long long mount, cover /* what we have mounted on it, or 0 */; };

// (nothing is asked of the volume's own server: it may be the one that waits)
static long look_at(int directory, const char* path, int flags, struct statx_part* about)
{
	return LINUX_SYSCALL(__NR_statx, directory, path, flags | AT_NO_AUTOMOUNT | AT_DONT_SYNC, STATX_MNT_ID, about);
}

static long open_at(int directory, const char* path, int flags)
{
	return LINUX_SYSCALL(__NR_openat, directory, path, RDONLY | CLOEXEC | flags, 0);
}

static void shut(int fd)
{
	LINUX_SYSCALL(__NR_close, fd);
}

// what a link of /proc leads to is on the volume (however it was reached: a view of a part of it is another mount)
static int leads_there(int directory, const char* link, const struct volume* volume, int* is_link)
{
	struct statx_part about;
	if (look_at(directory, link, 0, &about) != 0 || about.dev_major != volume->major || about.dev_minor != volume->minor)
		return 0;
	if (is_link)
		*is_link = (about.mode & KIND) == LINK;
	return 1;
}

// What /proc doesn't let this process see of another can't be told; anything else that fails is of a process that has ended.
static int not_shown(long error)
{
	return error == -E_ACCES || error == -E_PERM ? -E_ACCES : 0;
}

// PROCMAP_QUERY of /proc/<number>/maps (Linux 6.11): one mapping, without its line of text
struct mapping
{
	unsigned long long size, asked, from, start, end, flags, page_size, offset, inode;
	unsigned int dev_major, dev_minor, name_size, build_id_size;
	unsigned long long name, build_id;
};
enum { MAPPING_AT_OR_AFTER = 0x10, MAPPING_OF_A_FILE = 0x20 };
#define MAPPING_QUERY 0xc0686611ul
_Static_assert(sizeof(struct mapping) == 0x68, "as the request says");

struct text { int fd; long at, length; char room[2048]; };

static int next(struct text* text)
{
	if (text->at == text->length)
	{
		do
			text->length = LINUX_SYSCALL(__NR_read, text->fd, text->room, sizeof(text->room));
		while (text->length == -E_INTR);
		text->at = 0;
		if (text->length <= 0)
		{
			text->length = 0;
			return -1;
		}
	}
	return (unsigned char) text->room[text->at++];
}

static unsigned long long number(struct text* text, int base, int* after)
{
	unsigned long long value = 0;
	int c;
	for (;;)
	{
		c = next(text);
		int digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : 99;
		if (digit >= base)
			break;
		value = value * base + digit;
	}
	*after = c;
	return value;
}

static int skip_to(struct text* text, int end)
{
	int c;
	do
		c = next(text);
	while (c != end && c != '\n' && c >= 0);
	return c;
}

// one of the process's mappings is of a file there (a program that runs from it, with its file closed long since)
static int maps_of_it(int process, const struct volume* volume)
{
	struct text text = { .fd = open_at(process, "maps", 0) };
	int found = 0, c = 0;
	if (text.fd < 0)
		return not_shown(text.fd);
	struct mapping mapping = { .size = sizeof(mapping), .asked = MAPPING_AT_OR_AFTER | MAPPING_OF_A_FILE };
	long ret;
	while ((ret = LINUX_SYSCALL(__NR_ioctl, text.fd, MAPPING_QUERY, &mapping)) == 0 && !found)
	{
		found = mapping.dev_major == volume->major && mapping.dev_minor == volume->minor;
		mapping.from = mapping.end;
	}
	if (ret != -E_NOTTY && ret != -E_INVAL)
		c = -1; // (it was answered)
	// <from>-<to> <rights> <offset> <major>:<minor> <inode> <path>
	while (!found && c >= 0)
	{
		for (int i = 0; i < 3 && (c = skip_to(&text, ' ')) == ' '; i++)
			;
		if (c != ' ')
			continue;
		unsigned long long major = number(&text, 16, &c), minor = c == ':' ? number(&text, 16, &c) : 0;
		found = c == ' ' && major == volume->major && minor == volume->minor;
		if (c != '\n' && c >= 0)
			c = skip_to(&text, '\n');
	}
	shut(text.fd);
	return found;
}

static int says(struct text* text, const char* word, int* after)
{
	int same = 1, c;
	while ((c = next(text)) != ' ' && c != ',' && c != '\n' && c >= 0)
		same = same && *word && c == *word++;
	*after = c;
	return same && !*word;
}

// Another volume is mounted on it. (-EINVAL: it can't be told, or it isn't for us to take off. The same volume is mounted
// elsewhere too, and what a process has of it says nothing about this place; or something can be written to it; or it is
// another's cover.)
static int carries_another(const struct volume* volume)
{
	struct text text = { .fd = open_at(AT_CWD, "/proc/self/mountinfo", 0) };
	int found = 0, ours = 0, c = 0;
	if (text.fd < 0)
		return (int) text.fd;
	// <number> <number of the one it is on> <major>:<minor> <root> <place> <options> [<more> ...] - <type> <source> <options>
	while (c >= 0)
	{
		unsigned long long mount = number(&text, 10, &c), on = c == ' ' ? number(&text, 10, &c) : 0;
		unsigned long long major = c == ' ' ? number(&text, 10, &c) : 0, minor = c == ':' ? number(&text, 10, &c) : 0;
		if (c == ' ')
		{
			found |= on == volume->mount && mount != volume->cover;
			if (mount != volume->mount)
				ours -= major == volume->major && minor == volume->minor ? 2 : 0;
			else if ((c = skip_to(&text, ' ')) == ' ' && (c = skip_to(&text, ' ')) == ' ' && says(&text, "ro", &c))
			{
				while (c == ' ' || c == ',')
					if (says(&text, "-", &c))
						break;
				if (c == ' ' && (c = skip_to(&text, ' ')) == ' ')
					ours += !says(&text, MOUNT_COVER, &c);
			}
		}
		if (c != '\n' && c >= 0)
			c = skip_to(&text, '\n');
	}
	shut(text.fd);
	return found ? 1 : ours == 1 ? 0 : -E_INVAL;
}

static int is_number(const char* name)
{
	return name[0] >= '0' && name[0] <= '9';
}

// The calls in this library that take a path walk it with descriptors of their own, opened as places only (O_PATH) and closed
// before the call returns: they are calls under way, not open files. A program's own descriptor is such a one only where it has
// opened a symbolic link itself (O_SYMLINK).
static int is_open(int process, const char* descriptor)
{
	char path[32] = "fdinfo/";
	int length = 7, c = 0;
	while (*descriptor && length < (int) sizeof(path) - 1)
		path[length++] = *descriptor++;
	path[length] = 0;
	struct text text = { .fd = open_at(process, path, 0) };
	if (text.fd < 0)
		return 0; // (closed since)
	// pos: <decimal>, flags: <octal>, ... (or nothing, if it is closed between the two calls)
	unsigned long long flags = 0;
	if (skip_to(&text, '\n') == '\n' && skip_to(&text, '\t') == '\t')
		flags = number(&text, 8, &c);
	shut(text.fd);
	return c == '\n' && !(flags & ONLY_A_PLACE);
}

static int files_of_it(int process, const struct volume* volume)
{
	char entries[1024];
	long got;
	int found = 0, is_link, files = open_at(process, "fd", DIRECTORY);
	if (files < 0)
		return not_shown(files);
	while (!found && (got = LINUX_SYSCALL(__NR_getdents64, files, entries, sizeof(entries))) > 0)
		for (long at = 0; at < got && !found; at += *(unsigned short*) (entries + at + 16))
			found = is_number(entries + at + 19) && leads_there(files, entries + at + 19, volume, &is_link)
				&& (is_link || is_open(process, entries + at + 19));
	shut(files);
	return found;
}

static int is_held(const struct volume* volume)
{
	char entries[2048];
	int found = carries_another(volume), unknown = 0;
	// (the mappings last: they are the longest to read)
	for (int look = 0; look < 2 && found == 0; look++)
	{
		long got = 0;
		int processes = open_at(AT_CWD, "/proc", DIRECTORY);
		if (processes < 0)
			return processes;
		while (found == 0 && (got = LINUX_SYSCALL(__NR_getdents64, processes, entries, sizeof(entries))) > 0)
			for (long at = 0; at < got && found == 0; at += *(unsigned short*) (entries + at + 16))
			{
				int process = is_number(entries + at + 19) ? open_at(processes, entries + at + 19, DIRECTORY) : -1;
				if (process < 0)
					continue;
				found = look ? maps_of_it(process, volume)
					: leads_there(process, "cwd", volume, 0) || leads_there(process, "root", volume, 0) ? 1
					: files_of_it(process, volume);
				if (found < 0)
					unknown = found, found = 0;
				shut(process);
			}
		shut(processes);
		if (got < 0)
			return (int) got;
	}
	return found ? found : unknown;
}

static int volume_at(const char* host_path, struct volume* volume)
{
	struct statx_part about;
	long ret = look_at(AT_CWD, host_path, AT_NO_FOLLOW, &about);
	if (ret < 0)
		return (int) ret;
	if (!(about.mask & STATX_MNT_ID) || !(about.attributes & ATTR_MOUNT_ROOT))
		return -E_INVAL;
	*volume = (struct volume) { about.dev_major, about.dev_minor, about.mount, 0 };
	return 0;
}

int mount_is_held(const char* host_path)
{
	struct volume volume;
	int ret = volume_at(host_path, &volume);
	return ret < 0 ? ret : is_held(&volume);
}

// an empty volume that nothing can be written to, mounted nowhere yet
static int new_cover(void)
{
	int ret, cover = -1, context = (int) LINUX_SYSCALL(__NR_fsopen, "tmpfs", 1 /* close on exec */);
	if (context < 0)
		return context;
	ret = (int) LINUX_SYSCALL(__NR_fsconfig, context, SET_STRING, "source", MOUNT_COVER, 0);
	if (ret == 0)
		ret = (int) LINUX_SYSCALL(__NR_fsconfig, context, SET_STRING, "mode", "555", 0);
	if (ret == 0)
		ret = (int) LINUX_SYSCALL(__NR_fsconfig, context, CREATE, 0, 0, 0);
	if (ret == 0)
		ret = cover = (int) LINUX_SYSCALL(__NR_fsmount, context, 1 /* close on exec */, COVER);
	shut(context);
	return ret < 0 ? ret : cover;
}

// Unmounts the volume that this descriptor is the root of, with the cover on it. Linux unmounts only what is topmost at a path,
// which is the cover: so both are moved to a folder that is this process's alone, and it does so there.
static int take_away(int volume)
{
	static const char* const places[] = { "/proc/self/attr", "/proc/self/ns" };
	int ret = -E_INVAL;
	for (int i = 0; i < 2; i++)
	{
		ret = (int) LINUX_SYSCALL(__NR_move_mount, volume, "", AT_CWD, places[i], MOVE_FROM_EMPTY);
		if (ret != 0)
			continue;
		LINUX_SYSCALL(__NR_umount2, places[i], DETACH);
		return (int) LINUX_SYSCALL(__NR_umount2, places[i], DETACH);
	}
	return ret;
}

int mount_take_off(const char* host_path)
{
	struct volume volume;
	struct statx_part about;
	int ret = volume_at(host_path, &volume);
	if (ret == 0)
		ret = is_held(&volume);
	if (ret != 0)
		return ret < 0 ? ret : -E_BUSY;
	// Nobody has it; that has to be true still when it goes. From the moment the cover is on it nobody gets hold of it any more,
	// and nothing can be written there that would vanish below it if it stays.
	int cover, below = open_at(AT_CWD, host_path, ONLY_A_PLACE | DIRECTORY | NO_LINK);
	if (below < 0)
		return below;
	ret = look_at(below, "", AT_EMPTY, &about) != 0 || about.mount != volume.mount ? -E_INVAL : 0; // (another took it off, or put one on)
	ret = cover = ret == 0 ? new_cover() : ret;
	if (cover >= 0)
	{
		// (the descriptor keeps another's plain umount() from taking the cover off)
		ret = look_at(cover, "", AT_EMPTY, &about) == 0 ? (int) LINUX_SYSCALL(__NR_move_mount, cover, "", below, "", MOVE_FROM_EMPTY | MOVE_TO_EMPTY) : -E_INVAL;
		if (ret == 0)
		{
			volume.cover = about.mount;
			ret = is_held(&volume) == 0 ? take_away(below) : -E_BUSY;
			if (ret != 0)
				LINUX_SYSCALL(__NR_umount2, host_path, DETACH);
		}
		shut(cover);
	}
	shut(below);
	return ret;
}
