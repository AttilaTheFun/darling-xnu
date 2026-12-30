#include <darling/emulation/xnu_syscall/bsd/helper/network/sockuser.h>

#include <stddef.h>
#include <sys/errno.h>
#include <mach/message.h>

#include <darlingserver/rpc.h>
#include <darlingserver/socket-users.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/sysctl_proc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/peercred.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockutil.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getpeername.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/setsockopt.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/access.h>

#define L_SOL_SOCKET 1
#define L_SO_ACCEPTCONN 30
#define L_SO_DOMAIN 39
#define L_SO_TYPE 3
#define L_SO_PEERCRED 17
#define L_AF_UNIX 1
#define L_SOCK_STREAM 1
#define L_POLLHUP 0x10
#define L_ENOTSOCK 88

#define LOCAL_PEERPID 2
#define LOCAL_PEEREPID 3
#define LOCAL_PEERTOKEN 6

#define NUMBER SOCKET_USERS_NUMBER
#define SIDE SOCKET_USERS_SIDE
#define TAG SOCKET_USERS_TAG
#define IS_TAG SOCKET_USERS_IS_TAG

uint64_t sockuser_known[SOCKUSER_FDS];
static struct socket_users* mapped;
static uint64_t own;

// A process as the records have it: its pid, and above that when it started (the low half of the clock ticks in
// /proc/<pid>/stat), so that a later process with the same pid isn't taken for it. 0 if there is none.
static uint64_t process(int32_t pid)
{
	char path[32], stat[512];
	// (Darwin's /proc, whose numbers are the ones here: Linux's may be of the namespace outside)
	__simple_sprintf(path, "/proc/%d/stat", pid);
	if (!read_string(path, stat, sizeof(stat)))
		return 0;
	long size = 0, at;
	while (stat[size] != 0)
		++size;
	// (field 22, counted from the name's closing bracket, as the name can hold anything)
	for (at = size - 1; at >= 0 && stat[at] != ')'; --at)
		;
	if (at < 0)
		return 0;
	for (int field = 2; field < 22 && at < size; ++at)
		field += stat[at] == ' ';
	uint64_t started = 0;
	for (; at < size && stat[at] >= '0' && stat[at] <= '9'; ++at)
		started = started * 10 + (stat[at] - '0');
	return started << 32 | (uint32_t) pid;
}

static uint64_t me(void)
{
	uint64_t now = __atomic_load_n(&own, __ATOMIC_RELAXED);
	if (now == 0) {
		now = process(LINUX_SYSCALL0(__NR_getpid));
		__atomic_store_n(&own, now, __ATOMIC_RELAXED);
	}
	return now;
}

void sockuser_postfork_child(void)
{
	own = 0;
}

static struct socket_users* records(void)
{
	struct socket_users* there = __atomic_load_n(&mapped, __ATOMIC_ACQUIRE);
	if (there != NULL)
		return there;

	// (Linux's /dev/shm; the numbers go on for as long as the file is there, so one is never another's. A link isn't
	// followed, and ftruncate takes nothing but a regular file)
	long fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, SOCKET_USERS_PATH,
		LINUX_O_RDWR | LINUX_O_CREAT | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0600);
	if (fd < 0)
		return NULL;
	long at = LINUX_SYSCALL(__NR_ftruncate, fd, sizeof(struct socket_users));
	if (at == 0)
		at = LINUX_SYSCALL(__NR_mmap, 0, sizeof(struct socket_users), 3 /* read, write */, 1 /* MAP_SHARED */, fd, 0);
	LINUX_SYSCALL1(__NR_close, fd);
	if (at < 0 && at > -4096)
		return NULL;
	// (two threads that get here at once each make a mapping, and either will do)
	__atomic_store_n(&mapped, (struct socket_users*) at, __ATOMIC_RELEASE);
	return (struct socket_users*) at;
}

static struct socket_users_record* record_of(uint64_t number)
{
	struct socket_users* all = records();
	if (all == NULL || number == 0)
		return NULL;
	struct socket_users_record* record = &all->record[number % SOCKET_USERS_RECORDS];
	return __atomic_load_n(&record->number, __ATOMIC_ACQUIRE) == number ? record : NULL;
}

// A record for a new connection or a listener (the oldest goes): its number
static uint64_t take_record(uint64_t first, uint64_t second)
{
	struct socket_users* all = records();
	if (all == NULL)
		return 0;
	uint64_t number = NUMBER(__atomic_add_fetch(&all->taken, 1, __ATOMIC_RELAXED));
	if (number == 0)
		return 0;
	struct socket_users_record* record = &all->record[number % SOCKET_USERS_RECORDS];
	__atomic_store_n(&record->number, 0, __ATOMIC_RELEASE);
	record->last[0] = first;
	record->last[1] = second;
	record->shut = 0;
	__atomic_store_n(&record->number, number, __ATOMIC_RELEASE);
	return number;
}

static long tag_get(int fd, uint64_t* tag)
{
	unsigned int len = sizeof(*tag);
	return linux_getsockopt(fd, L_SOL_SOCKET, SOCKET_USERS_OPTION, tag, &len);
}

static bool tag_put(int fd, uint64_t tag)
{
#ifdef __NR_socketcall
	return LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SETSOCKOPT, ((long[6]) { fd, L_SOL_SOCKET, SOCKET_USERS_OPTION, &tag, sizeof(tag) })) == 0;
#else
	return LINUX_SYSCALL(__NR_setsockopt, fd, L_SOL_SOCKET, SOCKET_USERS_OPTION, &tag, sizeof(tag)) == 0;
#endif
}

static void remember(int fd, uint64_t what)
{
	if ((unsigned int) fd < SOCKUSER_FDS)
		__atomic_store_n(&sockuser_known[fd], what, __ATOMIC_RELAXED);
}

static int option(int fd, int name)
{
	int value = 0;
	unsigned int len = sizeof(value);
	return linux_getsockopt(fd, L_SOL_SOCKET, name, &value, &len) < 0 ? -1 : value;
}

// What fd is: a tag, 1, or 0 where that isn't settled yet (a new Unix socket, a descriptor that isn't open)
static uint64_t look(int fd)
{
	uint64_t tag;
	long ret = tag_get(fd, &tag);
	if (ret < 0)
		return ret == -L_ENOTSOCK ? 1 : 0;
	if (IS_TAG(tag))
		return tag;
	if (option(fd, L_SO_DOMAIN) != L_AF_UNIX || option(fd, L_SO_TYPE) != L_SOCK_STREAM)
		return 1;
	struct { int pid; unsigned int uid, gid; } peer;
	unsigned int len = sizeof(peer);
	if (linux_getsockopt(fd, L_SOL_SOCKET, L_SO_PEERCRED, &peer, &len) < 0)
		return 0;
	return peer.uid == (unsigned int) -1 && peer.gid == (unsigned int) -1 ? 0 : 1;
}

void sockuser_use(int fd)
{
	uint64_t known = (unsigned int) fd < SOCKUSER_FDS ? __atomic_load_n(&sockuser_known[fd], __ATOMIC_RELAXED) : 0;
	if (known == 0) {
		known = look(fd);
		if (known != 0)
			remember(fd, known);
	}
	if (known <= 1)
		return;
	struct socket_users_record* record = record_of(NUMBER(known));
	if (record == NULL || __atomic_load_n(&record->last[SIDE(known)], __ATOMIC_RELAXED) == me())
		return;
	// (another process used it since, which is rare: whether the descriptor is still that socket is looked at again)
	uint64_t now;
	if (tag_get(fd, &now) < 0 || now != known) {
		sockuser_forget(fd);
		return;
	}
	__atomic_store_n(&record->last[SIDE(known)], me(), __ATOMIC_RELAXED);
}

// fd's own record, or a new one
static uint64_t own_record(int fd)
{
	uint64_t tag;
	if (tag_get(fd, &tag) < 0)
		return 0;
	struct socket_users_record* record = IS_TAG(tag) ? record_of(NUMBER(tag)) : NULL;
	if (record != NULL) {
		__atomic_store_n(&record->last[SIDE(tag)], me(), __ATOMIC_RELAXED);
		return NUMBER(tag);
	}
	uint64_t number = take_record(me(), 0);
	if (number == 0 || !tag_put(fd, TAG(number, 0)))
		return 0;
	remember(fd, TAG(number, 0));
	return number;
}

uint64_t sockuser_connects(int fd)
{
	return option(fd, L_SO_TYPE) == L_SOCK_STREAM ? own_record(fd) : 0;
}

uint64_t sockuser_listens(int fd)
{
	return own_record(fd);
}

void sockuser_connected(int fd, uint64_t number)
{
	struct socket_users_record* record = record_of(number);
	struct socket_users_record* listener = record_of(peercred_number(fd));
	if (record == NULL || listener == NULL)
		return;
	// (it may have been accepted already)
	uint64_t none = 0;
	__atomic_compare_exchange_n(&record->last[1], &none, __atomic_load_n(&listener->last[0], __ATOMIC_RELAXED), false,
		__ATOMIC_RELAXED, __ATOMIC_RELAXED);
}

void sockuser_accepted(int fd)
{
	uint64_t number = peercred_number(fd);
	struct socket_users_record* record = record_of(number);
	sockuser_forget(fd);
	if (record == NULL)
		return;
	__atomic_store_n(&record->last[1], me(), __ATOMIC_RELAXED);
	if (tag_put(fd, TAG(number, 1)))
		remember(fd, TAG(number, 1));
}

void sockuser_paired(const int sv[2])
{
	uint64_t number = take_record(me(), me());
	for (int side = 0; side < 2; ++side) {
		sockuser_forget(sv[side]);
		if (number != 0 && tag_put(sv[side], TAG(number, side)))
			remember(sv[side], TAG(number, side));
	}
}

void sockuser_shutdown(int fd, int how)
{
	uint64_t tag;
	if (tag_get(fd, &tag) < 0 || !IS_TAG(tag))
		return;
	struct socket_users_record* record = record_of(NUMBER(tag));
	if (record != NULL && how >= 0 && how <= 2)
		__atomic_fetch_or(&record->shut, (uint64_t) (how + 1) << 2 * SIDE(tag), __ATOMIC_SEQ_CST);
}

// The last user of the socket at fd's other end: 0 or a negative BSD errno
static long peer_last(int fd, uint64_t* last)
{
	uint64_t tag;
	struct { int pid; unsigned int uid, gid; } peer;
	unsigned int len = sizeof(peer);

	if (option(fd, L_SO_ACCEPTCONN) > 0)
		return -ENOTCONN;
	if (option(fd, L_SO_TYPE) == L_SOCK_STREAM) {
		if (linux_getsockopt(fd, L_SOL_SOCKET, L_SO_PEERCRED, &peer, &len) < 0)
			return -EOPNOTSUPP;
		if (peer.uid == (unsigned int) -1 && peer.gid == (unsigned int) -1)
			return -ENOTCONN;
	} else {
		char name[128];
		len = sizeof(name);
#ifdef __NR_socketcall
		if (LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_GETPEERNAME, ((long[6]) { fd, name, &len })) < 0)
#else
		if (LINUX_SYSCALL(__NR_getpeername, fd, name, &len) < 0)
#endif
			return -ENOTCONN;
	}
	if (option(fd, L_SO_TYPE) != L_SOCK_STREAM || tag_get(fd, &tag) < 0 || !IS_TAG(tag))
		return -EOPNOTSUPP;
	struct socket_users_record* record = record_of(NUMBER(tag));
	if (record == NULL)
		return -EOPNOTSUPP;

	struct { int fd; short events, revents; } hung_up = { fd, 0, 0 };
	struct { long sec, nsec; } at_once = { 0, 0 };
	if (LINUX_SYSCALL(__NR_ppoll, &hung_up, 1, &at_once, NULL, 0) < 0)
		return -EOPNOTSUPP;
	if (hung_up.revents & L_POLLHUP) {
		// Neither way is open: the other end is closed, or shutdown() did it, here or there
		uint64_t shut = __atomic_load_n(&record->shut, __ATOMIC_SEQ_CST);
		uint64_t mine = shut >> 2 * SIDE(tag) & 3, other = shut >> 2 * !SIDE(tag) & 3;
		bool receiving = (mine & 1) || (other & 2), sending = (mine & 2) || (other & 1);
		return receiving && sending ? -EOPNOTSUPP : -ENOTCONN;
	}
	*last = socket_users_peer(records(), tag);
	return *last == 0 ? -EOPNOTSUPP : 0;
}

long sockuser_get(int fd, int optname, void* optval, int* optlen)
{
	audit_token_t token;
	uint64_t last;

	if (optname != LOCAL_PEERPID && optname != LOCAL_PEEREPID && optname != LOCAL_PEERTOKEN)
		return -EOPNOTSUPP;
	long ret = peer_last(fd, &last);
	if (ret < 0)
		return ret;
	int32_t pid = (int32_t) last;
	if (optname != LOCAL_PEERTOKEN)
		return peercred_copyout(&pid, sizeof(pid), optval, optlen);
	// An ended user has no token, though another process keeps the socket open; nor may a later process with its pid stand
	// for it.
	if (process(pid) != last)
		return -EINVAL;
	// The server looks at the socket too, and answers only where Linux itself names this process: the one that opened the
	// other end. An end that was passed on or inherited is refused.
	unsigned int* val = token.val;
	if (dserver_rpc_socket_peer_token(fd, &val[0], &val[1], &val[2], &val[3], &val[4], &val[5], &val[6], &val[7]) != 0
		|| val[5] != (uint32_t) pid)
		return -EOPNOTSUPP;
	return peercred_copyout(&token, sizeof(token), optval, optlen);
}
