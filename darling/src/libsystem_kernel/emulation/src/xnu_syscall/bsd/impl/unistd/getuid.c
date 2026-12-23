#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

#include <stddef.h>
#include <libsimple/lock.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/errno.h>

#include <darlingserver/rpc.h>

// the UID and GID related calls are called frequently, so making a server call for them each time is expensive.
// instead, since the server never changes our UID and GID on its own (we're always the ones that tell it to change it),
// we can just cache the UID and GID and only inform the server when we want to change them.

static libsimple_rwlock_t uidgid_rwlock = LIBSIMPLE_RWLOCK_INITIALIZER;
static int32_t stored_uid = -1;
static int32_t stored_gid = -1;
// the real user and group IDs while they differ from the effective ones, as the server keeps them (it did keep them
// here, real_uid_kept, until an exec had to keep them too): -1 none kept, -2 not fetched yet
static int32_t kept_uid = -2;
static int32_t kept_gid = -2;

void __getuidgid(int32_t* uid, int32_t* gid) {
	int32_t tmp_uid = -1;
	int32_t tmp_gid = -1;

	libsimple_rwlock_lock_read(&uidgid_rwlock);
	tmp_uid = stored_uid;
	tmp_gid = stored_gid;
	libsimple_rwlock_unlock_read(&uidgid_rwlock);

	// if they're uninitialized, initialize them
	if (tmp_uid == -1 && tmp_gid == -1) {
		libsimple_rwlock_lock_write(&uidgid_rwlock);
		// check again if they're still uninitialized
		if (stored_uid == -1 && stored_gid == -1) {
			// fetch them from the server

			// NOTE: there's no possibility of deadlock here. the server needs the task lock to read/write
			//       the UID and GID, but the task lock is only held while in a server call (i.e. it doesn't
			//       remain locked after returning from a syscall). since the server doesn't even know about
			//       the `uidgid_rwlock` here, there's no chance of someone holding the task lock in the
			//       server while wanting the `uidgid_lock`.
			if (dserver_rpc_uidgid(-1, -1, &stored_uid, &stored_gid) < 0) {
				__simple_abort();
			}
		}
		tmp_uid = stored_uid;
		tmp_gid = stored_gid;
		libsimple_rwlock_unlock_write(&uidgid_rwlock);
	}

	if (uid) {
		*uid = tmp_uid;
	}
	if (gid) {
		*gid = tmp_gid;
	}
};

int __files_have_owners(void) {
	int32_t uid;
	__getuidgid(&uid, NULL);
	return uid >= 501; // (nobody, -2, is a service too)
};

long __setuidgid(int32_t uid, int32_t gid) {
	int ret = 0;

	libsimple_rwlock_lock_write(&uidgid_rwlock);
	// see note about impossibility of deadlocks in __getuidgid
	ret = dserver_rpc_uidgid(uid, gid, NULL, NULL);
	if (ret == 0) {
		// only -1 means "unchanged"; other negative values are real ids (e.g. -2 is `nobody`)
		if (uid != -1) {
			stored_uid = uid;
		}
		if (gid != -1) {
			stored_gid = gid;
		}
	} else {
		ret = errno_linux_to_bsd(ret);
	}
	libsimple_rwlock_unlock_write(&uidgid_rwlock);

	return ret;
};

void __getrealids(int32_t* uid, int32_t* gid) {
	libsimple_rwlock_lock_write(&uidgid_rwlock);
	if (kept_uid == -2) {
		if (dserver_rpc_real_ids(0, -1, -1, &kept_uid, &kept_gid) < 0) {
			kept_uid = kept_gid = -1;
		}
	}
	if (uid) {
		*uid = kept_uid;
	}
	if (gid) {
		*gid = kept_gid;
	}
	libsimple_rwlock_unlock_write(&uidgid_rwlock);
};

long __setrealids(int32_t uid, int32_t gid) {
	int32_t old_uid, old_gid;
	libsimple_rwlock_lock_write(&uidgid_rwlock);
	int ret = dserver_rpc_real_ids(1, uid, gid, &old_uid, &old_gid);
	if (ret == 0) {
		kept_uid = uid;
		kept_gid = gid;
	}
	libsimple_rwlock_unlock_write(&uidgid_rwlock);
	return ret < 0 ? errno_linux_to_bsd(ret) : 0;
};

long __seteuid_keeping_real(int32_t euid) {
	int32_t now = -1, real_kept = -1, gid_kept = -1;
	__getuidgid(&now, NULL);
	__getrealids(&real_kept, &gid_kept);
	int32_t real = real_kept != -1 ? real_kept : now;
	long ret = __setuidgid(euid, -1);
	if (ret == 0) {
		__setrealids(real != euid ? real : -1, gid_kept);
	}
	return ret;
};

long __setuid_real_too(int32_t uid) {
	long ret = __setuidgid(uid, -1);
	if (ret == 0) {
		int32_t gid_kept = -1;
		__getrealids(NULL, &gid_kept);
		__setrealids(-1, gid_kept);
	}
	return ret;
};

long sys_getuid(void)
{
	int32_t uid, real_kept = -1;
	__getrealids(&real_kept, NULL);
	if (real_kept != -1)
		return (uint32_t) real_kept;
	__getuidgid(&uid, NULL);
	// uid_t/gid_t are unsigned: return the value zero-extended, so that
	// ids such as -2 (nobody) are not taken for -errno.
	return (uint32_t) uid;
}
