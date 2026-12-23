#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/fd_wait.h>

#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_canceled.h>

// The waits under way: the descriptor plus one in an entry's low half; the thread's Linux ID in the high half, with
// one of the two bits below once a close has ended the wait. 0 is a free entry. An entry is taken with one
// compare-and-swap and given back with one exchange, so a signal's handler may wait or close at any point of either.
// A descriptor's waits are all in one row: a close looks at that row alone. A wait that finds its row full is made
// without an entry, and no close wakes it.
#define ROWS 64
#define ROW_LENGTH 14
#define ROW_CLOSING 4
#define CLOSED_SOCKET (1ull << 63)
#define CLOSED_PIPE   (1ull << 62)
#define THREAD(entry) ((int) (((entry) >> 32) & 0x3fffffff))
#define ENTRY(fd, tid) (((uint64_t) (uint32_t) (tid) << 32) | ((uint32_t) (fd) + 1u))

// A row's descriptors that are being closed, plus one: a close enters its descriptor here first and looks for waits
// then; a wait is entered first and looks here then. So one of the two sees the other, however close they come.
// (A close that finds no room here goes ahead without: a wait that begins at the same moment may be missed.)
static struct row
{
	uint64_t waits[ROW_LENGTH];
	uint32_t closing[ROW_CLOSING];
} __attribute__((aligned(128))) rows[ROWS];

// the calling thread's Linux ID, kept in the second half of its cancel slot (zeroed as the thread starts:
// set_thread_handles())
#define CANCEL_SLOT_TID 1

static int current_tid(uint32_t* slot)
{
	uint32_t tid = __atomic_load_n(&slot[CANCEL_SLOT_TID], __ATOMIC_RELAXED);
	if (tid == 0)
	{
		tid = LINUX_SYSCALL0(__NR_gettid);
		__atomic_store_n(&slot[CANCEL_SLOT_TID], tid, __ATOMIC_RELAXED);
	}
	return tid;
}

static uint64_t* wait_begin(int fd, int tid)
{
	uint64_t* row = rows[fd % ROWS].waits;
	for (int i = 0; i < ROW_LENGTH; i++)
	{
		uint64_t none = 0;
		if (__atomic_load_n(&row[i], __ATOMIC_RELAXED) == 0
				&& __atomic_compare_exchange_n(&row[i], &none, ENTRY(fd, tid), false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
			return &row[i];
	}
	return NULL;
}

long fd_wait_syscall(bool cancelable, int fd, long a2, long a3, long a4, long a5, long a6, int nr)
{
	static volatile uint8_t never;
	uint64_t* entry = NULL;
	int turn = 0;

again:
	// (before libpthread has registered there is no slot to keep the ID in, nor a second thread)
	if (fd >= 0 && bsdthread_registered())
		entry = wait_begin(fd, current_tid((uint32_t*) bsdthread_cancel_marked_slot()));

	if (entry == NULL)
		return cancelable ? pthread_cancelable_syscall_restart(fd, a2, a3, a4, a5, a6, nr)
				: linux_syscall(fd, a2, a3, a4, a5, a6, nr);

	// Being closed: after the close, then. What the number is can't be told before: Linux may have closed it already and
	// given it to a new file, which this call may be for (an EBADF here failed reads of files just opened). Afterwards
	// the call itself says EBADF, or reads the new file. Not for ever: the close may be what this very thread was
	// doing, in a signal's handler now.
	const uint32_t* closing = rows[fd % ROWS].closing;
	for (int i = 0; i < ROW_CLOSING && turn < 120; i++)
	{
		if (__atomic_load_n(&closing[i], __ATOMIC_SEQ_CST) == (uint32_t) fd + 1u)
		{
			__atomic_store_n(entry, 0, __ATOMIC_SEQ_CST);
			struct { long sec, nsec; } pause = { 0, 1000000 };
			if (turn++ < 20)
				LINUX_SYSCALL0(__NR_sched_yield);
			else
				LINUX_SYSCALL(__NR_nanosleep, &pause, NULL);
			goto again;
		}
	}

	long ret;
	for (;;)
	{
		unsigned long handlers = sigexc_handlers_run();

		// (both ways the syscall is made in linux_syscall_cancelable()'s window, which the handler of the signal
		// that a close sends knows how to leave)
		ret = cancelable ? pthread_cancelable_syscall(fd, a2, a3, a4, a5, a6, nr)
				: linux_syscall_cancelable(fd, a2, a3, a4, a5, a6, nr, &never);

		if (ret != -LINUX_EINTR || (__atomic_load_n(entry, __ATOMIC_SEQ_CST) & (CLOSED_SOCKET | CLOSED_PIPE)))
			break;
		// interrupted: by a handler of the guest's, or to act on a cancellation, or by nothing the guest sees
		if (sigexc_handlers_run() != handlers || (cancelable && pthread_testcancel_presyscall()))
			break;
	}

	uint64_t left = __atomic_exchange_n(entry, 0, __ATOMIC_SEQ_CST);

	// (a call that got its data as the close came keeps it)
	if (ret == -LINUX_EINTR && (left & (CLOSED_SOCKET | CLOSED_PIPE)))
		return (left & CLOSED_PIPE) ? FD_WAIT_CLOSED_PIPE : FD_WAIT_CLOSED_SOCKET;
	return ret;
}

// Linux tells a Unix socket's peer of a close with data left unread by an error (ECONNRESET), once; XNU's reads the end,
// as after any close. (TCP says ECONNRESET in both. tools/calls/close-unread.c in juicebox)
static bool is_unix_socket(int fd)
{
	int domain = 0, size = sizeof(domain);
#ifdef __NR_getsockopt
	if (LINUX_SYSCALL(__NR_getsockopt, fd, 1 /* SOL_SOCKET */, 39 /* SO_DOMAIN */, &domain, &size) < 0)
		return false;
#endif
	return domain == 1 /* AF_UNIX */;
}

long fd_wait_read_result(int fd, long result)
{
	if (result == FD_WAIT_CLOSED_SOCKET)
		return -EBADF;
	if (result == FD_WAIT_CLOSED_PIPE)
		return 0;
	if (result == -LINUX_ECONNRESET && is_unix_socket(fd))
		return 0;
	return result < 0 ? errno_linux_to_bsd(result) : result;
}

static bool starts_with(const char* text, const char* prefix)
{
	while (*prefix != '\0')
		if (*text++ != *prefix++)
			return false;
	return true;
}

// the bit that ends a wait on fd, or 0 where a close is left to go as Linux's does
static uint64_t closed_bit(int fd)
{
	char path[48], target[32];
	__simple_sprintf(path, "/proc/self/fd/%d", fd);
	long n = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, path, target, sizeof(target) - 1);
	if (n <= 0)
		return 0;
	target[n] = '\0';
	return starts_with(target, "socket:") ? CLOSED_SOCKET : starts_with(target, "pipe:") ? CLOSED_PIPE : 0;
}

__attribute__((noinline))
static void end_waits(int fd, uint64_t* row)
{
	uint64_t closed = closed_bit(fd);
	int self = LINUX_SYSCALL0(__NR_gettid), process = LINUX_SYSCALL0(__NR_getpid);

	if (closed == 0)
		return;

	for (int i = 0; i < ROW_LENGTH; i++)
	{
		uint64_t entry = __atomic_load_n(&row[i], __ATOMIC_SEQ_CST);
		if ((uint32_t) entry != (uint32_t) fd + 1u || (entry & (CLOSED_SOCKET | CLOSED_PIPE)))
			continue;

		int tid = THREAD(entry);
		// (a handler that closes what the call it interrupted waits on: Linux's own answer to that call will do)
		if (tid == self)
			continue;
		if (!__atomic_compare_exchange_n(&row[i], &entry, entry | closed, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
			continue;

		// Until the call has ended, as XNU's close waits for it too. The signal is sent again, as one that comes just
		// before the syscall's window is taken for nothing. An entry still there after some 40 ms is no wait's: its
		// thread has ended, or left the call by a longjmp() out of a signal's handler, or runs a handler now, after
		// which Linux itself finds the descriptor closed. It is freed.
		uint64_t ended = entry | closed;
		for (int turn = 0; turn < 50 && __atomic_load_n(&row[i], __ATOMIC_SEQ_CST) == ended; turn++)
		{
			if (LINUX_SYSCALL(__NR_tgkill, process, tid, SIGNAL_FD_CLOSED) == -LINUX_ESRCH)
				break;
			struct { long sec, nsec; } pause = { 0, turn < 10 ? 20000 : 1000000 };
			LINUX_SYSCALL(__NR_nanosleep, &pause, NULL);
		}
		__atomic_compare_exchange_n(&row[i], &ended, 0, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
	}
}

uint32_t* fd_wait_closing(int fd)
{
	if (fd < 0)
		return NULL;

	struct row* row = &rows[fd % ROWS];
	uint32_t* closing = NULL;
	for (int i = 0; i < ROW_CLOSING && closing == NULL; i++)
	{
		uint32_t none = 0;
		if (__atomic_compare_exchange_n(&row->closing[i], &none, (uint32_t) fd + 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
			closing = &row->closing[i];
	}

	for (int i = 0; i < ROW_LENGTH; i++)
	{
		if ((uint32_t) __atomic_load_n(&row->waits[i], __ATOMIC_SEQ_CST) == (uint32_t) fd + 1u)
		{
			end_waits(fd, row->waits);
			break;
		}
	}
	return closing;
}

void fd_wait_closed(uint32_t* closing)
{
	if (closing != NULL)
		__atomic_store_n(closing, 0, __ATOMIC_SEQ_CST);
}

bool fd_wait_interrupted(void)
{
	int tid = LINUX_SYSCALL0(__NR_gettid);
	for (int r = 0; r < ROWS; r++)
	{
		for (int i = 0; i < ROW_LENGTH; i++)
		{
			uint64_t entry = __atomic_load_n(&rows[r].waits[i], __ATOMIC_SEQ_CST);
			if ((entry & (CLOSED_SOCKET | CLOSED_PIPE)) && THREAD(entry) == tid)
				return true;
		}
	}
	return false;
}

void fd_wait_postfork_child(void)
{
	for (int r = 0; r < ROWS; r++)
	{
		for (int i = 0; i < ROW_LENGTH; i++)
			__atomic_store_n(&rows[r].waits[i], 0, __ATOMIC_RELAXED);
		for (int i = 0; i < ROW_CLOSING; i++)
			__atomic_store_n(&rows[r].closing[i], 0, __ATOMIC_RELAXED);
	}
	if (bsdthread_registered())
		((uint32_t*) bsdthread_cancel_marked_slot())[CANCEL_SLOT_TID] = 0;
}
