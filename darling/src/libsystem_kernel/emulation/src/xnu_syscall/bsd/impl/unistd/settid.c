#include <darling/emulation/xnu_syscall/bsd/impl/unistd/settid.h>

#include <errno.h>
#include <stdatomic.h>
#include <stddef.h>
#include <libsimple/lock.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

// The identities that threads have assumed with settid(). As in XNU they are a thread's own: the process keeps its IDs, and
// giving the identity up brings them back. (It changed the whole process before, and nothing brought them back: Spotlight's mds,
// which assumes a user's identity for a moment again and again, was that user from the first time on.) By the thread's Linux ID,
// as every slot that Darling has in a thread's own data is taken. Few programs do this and few threads at once, so for all others
// it costs one look at the count.
// A thread that such a thread starts has the identity from its first instruction on (workqueue threads never inherit one), and a
// process that it starts is that user.
// NOTE: the server knows the process's IDs only.

// XNU's KAUTH_UID_NONE / KAUTH_GID_NONE: settid(NONE, NONE) gives up the assumed identity
#define DARLING_KAUTH_ID_NONE ((int)(~0u - 100))

#define ASSUMED_IDS_MAX 256

static struct {
	int thread; // 0: free; assumed_waiting: for the thread that starts with this pthread object
	void* pthread;
	int32_t uid;
	int32_t gid;
} assumed[ASSUMED_IDS_MAX];
static const int assumed_waiting = -1;
static _Atomic int assumed_count = 0;
static libsimple_lock_t assumed_lock = LIBSIMPLE_LOCK_INITIALIZER;

// with the lock held: the entry of `thread` (0: a free one), or -1
static int assumed_find(int thread) {
	for (int i = 0; i < ASSUMED_IDS_MAX; ++i) {
		if (assumed[i].thread == thread) {
			return i;
		}
	}
	return -1;
};

bool __assumed_ids(int32_t* uid, int32_t* gid) {
	if (atomic_load_explicit(&assumed_count, memory_order_relaxed) == 0) {
		return false;
	}

	int thread = LINUX_SYSCALL0(__NR_gettid);
	libsimple_lock_lock(&assumed_lock);
	int i = assumed_find(thread);
	if (i >= 0) {
		if (uid) {
			*uid = assumed[i].uid;
		}
		if (gid) {
			*gid = assumed[i].gid;
		}
	}
	libsimple_lock_unlock(&assumed_lock);
	return i >= 0;
};

void __assumed_ids_thread_exit(void) {
	if (atomic_load_explicit(&assumed_count, memory_order_relaxed) == 0) {
		return;
	}

	int thread = LINUX_SYSCALL0(__NR_gettid);
	libsimple_lock_lock(&assumed_lock);
	int i = assumed_find(thread);
	if (i >= 0) {
		assumed[i].thread = 0;
		atomic_fetch_sub_explicit(&assumed_count, 1, memory_order_relaxed);
	}
	libsimple_lock_unlock(&assumed_lock);
};

static int assumed_find_waiting(void* pthread) {
	for (int i = 0; i < ASSUMED_IDS_MAX; ++i) {
		if (assumed[i].thread == assumed_waiting && assumed[i].pthread == pthread) {
			return i;
		}
	}
	return -1;
};

bool __assumed_ids_pass_on(void* pthread) {
	int32_t uid, gid;

	if (!__assumed_ids(&uid, &gid)) {
		return true;
	}

	libsimple_lock_lock(&assumed_lock);
	int i = assumed_find(0);
	if (i >= 0) {
		assumed[i].thread = assumed_waiting;
		assumed[i].pthread = pthread;
		assumed[i].uid = uid;
		assumed[i].gid = gid;
		atomic_fetch_add_explicit(&assumed_count, 1, memory_order_relaxed);
	}
	libsimple_lock_unlock(&assumed_lock);
	return i >= 0;
};

void __assumed_ids_not_started(void* pthread) {
	if (atomic_load_explicit(&assumed_count, memory_order_relaxed) == 0) {
		return;
	}

	libsimple_lock_lock(&assumed_lock);
	int i = assumed_find_waiting(pthread);
	if (i >= 0) {
		assumed[i].thread = 0;
		atomic_fetch_sub_explicit(&assumed_count, 1, memory_order_relaxed);
	}
	libsimple_lock_unlock(&assumed_lock);
};

void __assumed_ids_thread_start(void* pthread) {
	// (the count was raised before this thread was made)
	if (atomic_load_explicit(&assumed_count, memory_order_relaxed) == 0) {
		return;
	}

	int thread = LINUX_SYSCALL0(__NR_gettid);
	libsimple_lock_lock(&assumed_lock);
	// what an ended thread of the same number may have left behind isn't this one's
	int i = assumed_find(thread);
	if (i >= 0) {
		assumed[i].thread = 0;
		atomic_fetch_sub_explicit(&assumed_count, 1, memory_order_relaxed);
	}
	i = assumed_find_waiting(pthread);
	if (i >= 0) {
		assumed[i].thread = thread;
	}
	libsimple_lock_unlock(&assumed_lock);
};

void __assumed_ids_postfork_child(void) {
	// another thread may have held the lock at the fork
	assumed_lock = (libsimple_lock_t)LIBSIMPLE_LOCK_INITIALIZER;
	for (int i = 0; i < ASSUMED_IDS_MAX; ++i) {
		assumed[i].thread = 0;
	}
	atomic_store_explicit(&assumed_count, 0, memory_order_relaxed);
};

void __assumed_ids_to_child(int32_t uid, int32_t gid) {
	int32_t euid = -1;

	// (XNU gives the new process the thread's credential; here it takes the IDs itself, as the root that its creator has to be)
	__getuidgid(&euid, NULL);
	if (euid != 0) {
		__change_ids(change_ids_seteuid, 0, -1);
	}
	__change_ids(change_ids_setgid, gid, -1);
	__change_ids(change_ids_setuid, uid, -1);
};

long sys_settid(int uid, int gid)
{
	int32_t euid = -1;
	int thread = LINUX_SYSCALL0(__NR_gettid);
	long ret = 0;

	// the process has to be root's, whoever the thread is at the moment
	__getuidgid(&euid, NULL);
	if (euid != 0) {
		return -EPERM;
	}

	libsimple_lock_lock(&assumed_lock);
	int i = assumed_find(thread);
	if (uid == DARLING_KAUTH_ID_NONE) {
		if (i < 0) {
			ret = -EPERM; // nothing to give up
		} else {
			assumed[i].thread = 0;
			atomic_fetch_sub_explicit(&assumed_count, 1, memory_order_relaxed);
		}
	} else if (i >= 0) {
		ret = -EPERM; // one at a time
	} else if ((i = assumed_find(0)) < 0) {
		ret = -EAGAIN;
	} else {
		assumed[i].thread = thread;
		assumed[i].uid = uid;
		assumed[i].gid = gid;
		atomic_fetch_add_explicit(&assumed_count, 1, memory_order_relaxed);
	}
	libsimple_lock_unlock(&assumed_lock);
	return ret;
}
