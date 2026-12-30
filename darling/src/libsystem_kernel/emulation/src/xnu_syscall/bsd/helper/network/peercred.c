#include <darling/emulation/xnu_syscall/bsd/helper/network/peercred.h>

#include <stddef.h>
#include <stdint.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/ucred.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/sysctl_proc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockutil.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgroups.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/settid.h>

extern void* memcpy(void* dest, const void* src, __SIZE_TYPE__ n);
extern void* memset(void* dest, int c, __SIZE_TYPE__ n);

#define L_SOL_SOCKET 1
#define L_SO_TYPE 3
#define L_SO_PEERCRED 17
#define L_SO_ACCEPTCONN 30
#define L_SO_DOMAIN 39
#define L_SO_PEERGROUPS 59
#define L_SOCK_STREAM 1
#define L_AF_UNIX 1

#ifdef __NR_setgroups32
#define L_SETGROUPS __NR_setgroups32
#define L_GETGROUPS __NR_getgroups32
#else
#define L_SETGROUPS __NR_setgroups
#define L_GETGROUPS __NR_getgroups
#endif

// Linux sorts the groups, so each says which piece it is: 0x7b, the piece's number, and 16 bits of it. Piece 0 is the number of
// groups, 1 and 2 are the user's halves, 3 and 4 the first group's, and so on. The last three are the number's 48 bits.
#define PIECE 0x7b000000u
#define IS_PIECE(group) (((group) & 0xff000000u) == PIECE)
#define NUMBER_PIECE (3 + 2 * NGROUPS)
#define PIECES_MAX (NUMBER_PIECE + 3)

static int add_id(unsigned int* pieces, int count, unsigned int id)
{
	pieces[count] = PIECE | (unsigned int) count << 16 | (id & 0xffff);
	pieces[count + 1] = PIECE | (unsigned int) (count + 1) << 16 | id >> 16;
	return count + 2;
}

void peercred_note(struct peercred_noted* noted, int of_process, uint64_t number)
{
	int32_t uid, gid;
	unsigned int groups[NGROUPS], all[PEERCRED_LINUX_GROUPS_MAX + PIECES_MAX];
	long group_count;
	int count = 0;

	// as XNU's credential has them: the effective user, and the effective group as the first of the groups
	if (!of_process && __assumed_ids(&uid, &gid)) {
		group_count = 1;
	} else {
		__getuidgid(&uid, &gid);
		group_count = __getgroups(NGROUPS, groups);
		if (group_count < 1)
			group_count = 1;
	}
	groups[0] = gid;

	all[count++] = PIECE | (unsigned int) group_count;
	count = add_id(all, count, uid);
	for (long i = 0; i < group_count; ++i)
		count = add_id(all, count, groups[i]);
	for (int i = 0; number != 0 && i < 3; ++i)
		all[count++] = PIECE | (unsigned int) (NUMBER_PIECE + i) << 16 | (unsigned int) (number >> 16 * i & 0xffff);

	// (pieces among the thread's own: this is a signal's handler, inside another such call)
	noted->count = LINUX_SYSCALL(L_GETGROUPS, PEERCRED_LINUX_GROUPS_MAX, noted->groups);
	for (int i = 0; i < noted->count; ++i) {
		if (!IS_PIECE(noted->groups[i]))
			all[count++] = noted->groups[i];
	}
	// (where that isn't allowed the other end asks the server for the process's user)
	if (noted->count >= 0 && LINUX_SYSCALL(L_SETGROUPS, count, all) < 0)
		noted->count = -1;
}

void peercred_noted(const struct peercred_noted* noted)
{
	if (noted->count >= 0)
		LINUX_SYSCALL(L_SETGROUPS, noted->count, noted->groups);
}

int peercred_is_unix(int fd)
{
	int domain = 0;
	unsigned int len = sizeof(domain);
	long ret = linux_getsockopt(fd, L_SOL_SOCKET, L_SO_DOMAIN, &domain, &len);
	return ret < 0 ? (int) ret : domain == L_AF_UNIX;
}

uint64_t peercred_number(int fd)
{
	unsigned int all[PEERCRED_LINUX_GROUPS_MAX + PIECES_MAX];
	unsigned int len = sizeof(all), have = 0;
	uint64_t number = 0;

	if (linux_getsockopt(fd, L_SOL_SOCKET, L_SO_PEERGROUPS, all, &len) < 0)
		return 0;
	for (unsigned int i = 0; i < len / sizeof(all[0]); ++i) {
		unsigned int piece = ((all[i] >> 16) & 0xff) - NUMBER_PIECE;
		if (IS_PIECE(all[i]) && piece < 3) {
			number |= (uint64_t) (all[i] & 0xffff) << 16 * piece;
			have |= 1u << piece;
		}
	}
	return have == 7 ? number : 0;
}

long peercred_copyout(const void* value, unsigned int size, void* optval, int* optlen)
{
	if (optlen == NULL)
		return -EFAULT;
	unsigned int room = optval == NULL ? 0 : *optlen < 0 ? 0 : (unsigned int) *optlen;
	if (room > size)
		room = size;
	if (room > 0)
		memcpy(optval, value, room);
	*optlen = room;
	return 0;
}

static int put_together(const unsigned int* all, int count, struct xucred* cred)
{
	unsigned int half[PIECES_MAX];
	uint64_t have = 0;

	for (int i = 0; i < count; ++i) {
		unsigned int number = (all[i] >> 16) & 0xff;
		if (IS_PIECE(all[i]) && number < PIECES_MAX) {
			half[number] = all[i] & 0xffff;
			have |= 1ull << number;
		}
	}
	if (!(have & 1) || half[0] < 1 || half[0] > NGROUPS)
		return 0;
	uint64_t need = (1ull << (3 + 2 * half[0])) - 1;
	if ((have & need) != need)
		return 0;
	cred->cr_uid = half[1] | half[2] << 16;
	cred->cr_ngroups = half[0];
	for (unsigned int i = 0; i < half[0]; ++i)
		cred->cr_groups[i] = half[3 + 2 * i] | half[4 + 2 * i] << 16;
	return 1;
}
_Static_assert(PIECES_MAX < 64, "one bit for each piece");

long peercred_get(int fd, void* optval, int* optlen)
{
	struct { int pid; unsigned int uid, gid; } peer;
	unsigned int all[PEERCRED_LINUX_GROUPS_MAX + PIECES_MAX];
	int type = 0, listening = 0;
	unsigned int len = sizeof(type);
	struct xucred cred;

	long ret = linux_getsockopt(fd, L_SOL_SOCKET, L_SO_TYPE, &type, &len);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (type != L_SOCK_STREAM)
		return -EINVAL;
	len = sizeof(listening);
	ret = linux_getsockopt(fd, L_SOL_SOCKET, L_SO_ACCEPTCONN, &listening, &len);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	len = sizeof(peer);
	ret = linux_getsockopt(fd, L_SOL_SOCKET, L_SO_PEERCRED, &peer, &len);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	// (a listening socket holds its own process's, for those that connect; one that isn't connected has none)
	if (listening || (peer.uid == (unsigned int) -1 && peer.gid == (unsigned int) -1))
		return -ENOTCONN;

	memset(&cred, 0, sizeof(cred));
	cred.cr_version = XUCRED_VERSION;
	len = sizeof(all);
	ret = linux_getsockopt(fd, L_SOL_SOCKET, L_SO_PEERGROUPS, all, &len);
	if (ret < 0 || !put_together(all, len / sizeof(all[0]), &cred)) {
		// A Linux program, or a process that couldn't say it: what the server knows of that process now, or else Linux's
		int uid = peer.uid, gid = peer.gid, ruid, rgid;
		if (peer.pid > 0)
			darling_proc_owner(peer.pid, &uid, &gid, &ruid, &rgid);
		cred.cr_uid = uid;
		cred.cr_ngroups = 1;
		cred.cr_groups[0] = gid;
	}

	return peercred_copyout(&cred, sizeof(cred), optval, optlen);
}
