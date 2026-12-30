#ifndef NETWORK_PEERCRED_H
#define NETWORK_PEERCRED_H

#include <stdint.h>

// LOCAL_PEERCRED: the user and groups of a Unix socket's other end. XNU notes them once and never changes them again: the
// connecting thread's at connect(), for the accepted socket; the listening process's at listen(), for each socket that
// connects; and the maker's at socketpair(), for both ends (bsd/kern/uipc_usrreq.c, "unp_peercred management").
//
// Linux notes its own credentials at the same three moments (SO_PEERCRED, SO_PEERGROUPS), and they belong to the socket too:
// they outlive the process, and a descriptor passed on or inherited says the same. But every Darwin process is Linux's
// root, whoever it is here. So for the length of the call the thread has additional Linux groups that spell out its Darwin user
// and groups, and the other end reads them back. Linux gives a thread groups of its own, and additional ones that own
// nothing change nothing that a process may do. A number goes with them, for whatever else the two ends have to agree on
// (sockuser.h).
// (A signal handler that leaves a blocked connect() with siglongjmp() leaves the groups with the thread; the next call here
// filters them out.)

// Room for the thread's own Linux groups, while it has those too
#define PEERCRED_LINUX_GROUPS_MAX 64
struct peercred_noted {
	int count; // -1: nothing to put back
	unsigned int groups[PEERCRED_LINUX_GROUPS_MAX];
};

// Before and after a call at which Linux notes the credentials; of_process: the process's, though the thread has assumed others.
void peercred_note(struct peercred_noted* noted, int of_process, uint64_t number);
void peercred_noted(const struct peercred_noted* noted);

// The number that the other end of fd handed on; 0: none
uint64_t peercred_number(int fd);

// Whether fd is a Unix socket: 1 or 0, or a negative Linux errno
int peercred_is_unix(int fd);

// getsockopt(SOL_LOCAL, LOCAL_PEERCRED) on a Unix socket: 0 or a negative BSD errno
long peercred_get(int fd, void* optval, int* optlen);

// XNU's sooptcopyout(): as much of an option's value as there is room for
long peercred_copyout(const void* value, unsigned int size, void* optval, int* optlen);

#endif // NETWORK_PEERCRED_H
