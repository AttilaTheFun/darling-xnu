#include <darling/emulation/xnu_syscall/bsd/helper/disk/disk_volume.h>

#include <stddef.h>
#include <stdint.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

extern int strncmp(const char* a, const char* b, __SIZE_TYPE__ n);
extern __SIZE_TYPE__ strlen(const char* s);
extern __SIZE_TYPE__ strlcpy(char* dst, const char* src, __SIZE_TYPE__ size);
extern __SIZE_TYPE__ strlcat(char* dst, const char* src, __SIZE_TYPE__ size);

#define TYPE "fuse.hfs."
#define BSD_MNT_NOEXEC 0x00000004
#define VOLUME_FLAGS 0x00009019 // read-only, nosuid, nodev, local, dovolfs

// Linux' own
#define LINUX_AF_UNIX 1
#define LINUX_SOCK_SEQPACKET 5
#define LINUX_SOCK_CLOEXEC 02000000
#define LINUX_SOL_SOCKET 1
#define LINUX_SCM_RIGHTS 1
#define LINUX_MS_RDONLY 1
#define LINUX_MS_NOSUID 2
#define LINUX_MS_NODEV 4
#define LINUX_MS_NOEXEC 8
#define LINUX_EIO 5
#define LINUX_ENODEV 19
#define LINUX_EINTR 4

struct question { char disk[32]; }; // (for what it writes in its log)

// Asks the program outside to serve the volume in these blocks on an open /dev/fuse: the connection, or a negative Linux errno
static long volume_ask(int fuse, int blocks, const struct question* question)
{
	struct { uint16_t family; char path[108]; } address = { LINUX_AF_UNIX, DISK_VOLUMES };
	struct { size_t length; int level, type, fuse, blocks; } control = { 24, LINUX_SOL_SOCKET, LINUX_SCM_RIGHTS, fuse, blocks };
	struct { const void* base; size_t length; } part = { question, sizeof(*question) };
	struct { void* name; uint32_t name_length; void* parts; size_t part_count; void* control; size_t control_length; int flags; } message =
		{ NULL, 0, &part, 1, &control, sizeof(control), 0 };
	int answer = -LINUX_EIO;
	long connection = LINUX_SYSCALL(__NR_socket, LINUX_AF_UNIX, LINUX_SOCK_SEQPACKET | LINUX_SOCK_CLOEXEC, 0);

	if (connection < 0)
		return connection;
	long ret = LINUX_SYSCALL(__NR_connect, connection, &address, 2 + sizeof(DISK_VOLUMES));
	if (ret < 0)
		ret = -LINUX_ENODEV; // (nobody is there)
	else
		ret = LINUX_SYSCALL(__NR_sendmsg, connection, &message, 0);
	if (ret >= 0)
	{
		do
			ret = LINUX_SYSCALL(__NR_read, connection, &answer, sizeof(answer));
		while (ret == -LINUX_EINTR);
		ret = ret == sizeof(answer) ? -answer : -LINUX_EIO;
	}
	if (ret == 0)
		return connection;
	close_internal(connection);
	return ret;
}

long disk_volume_mount(const char* disk, int blocks, const char* on, unsigned int flags, unsigned int owner)
{
	struct question question = { 0 };
	char type[48], options[96], source[64] = "/dev/";
	unsigned long linux_flags = LINUX_MS_RDONLY | LINUX_MS_NOSUID | LINUX_MS_NODEV | (flags & BSD_MNT_NOEXEC ? LINUX_MS_NOEXEC : 0);

	if (strlcpy(question.disk, disk, sizeof(question.disk)) >= sizeof(question.disk))
		return -LINUX_ENODEV;
	strlcat(source, disk, sizeof(source));
	long fuse = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, "/dev/fuse", LINUX_O_RDWR | LINUX_O_CLOEXEC, 0);
	if (fuse < 0)
		return fuse;
	long ret = volume_ask(fuse, blocks, &question);
	if (ret >= 0)
	{
		const int connection = (int) ret;
		__simple_sprintf(type, TYPE "%x.%x", flags | VOLUME_FLAGS, owner);
		__simple_sprintf(options, "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other", (int) fuse);
		ret = LINUX_SYSCALL(__NR_mount, source, on, type, linux_flags, options);
		if (ret == 0)
			LINUX_SYSCALL(__NR_write, connection, "m", 1);
		close_internal(connection);
	}
	close_internal(fuse);
	return ret;
}

// (__simple_sprintf's %x has capital letters)
static const char* hexadecimal(const char* text, unsigned int* number)
{
	const char* from = text;
	for (*number = 0; (*text >= '0' && *text <= '9') || (*text >= 'A' && *text <= 'F'); text++)
		*number = *number << 4 | (unsigned int) (*text <= '9' ? *text - '0' : *text - 'A' + 10);
	return text == from ? NULL : text;
}

int disk_volume_is(const char* type, unsigned int* flags, unsigned int* owner)
{
	if (strncmp(type, TYPE, sizeof(TYPE) - 1) != 0)
		return 0;
	type = hexadecimal(type + sizeof(TYPE) - 1, flags);
	return type != NULL && *type == '.' && hexadecimal(type + 1, owner) != NULL;
}
