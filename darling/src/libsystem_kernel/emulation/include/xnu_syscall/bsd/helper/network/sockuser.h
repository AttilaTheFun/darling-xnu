#ifndef NETWORK_SOCKUSER_H
#define NETWORK_SOCKUSER_H

#include <stdint.h>

// The process at a Unix socket's other end: LOCAL_PEERPID, LOCAL_PEEREPID and LOCAL_PEERTOKEN. XNU answers with the process
// that used the other end last (bsd/kern/uipc_socket.c, so_update_last_owner_locked). A socket is used by making it, bind(),
// connect(), listen(), accept() (the new socket), a send, a receive, poll() and a new knote, but not by select(). The socket
// that a connect() makes at the listener's side has the listener's until it is accepted. So it is the child that a server
// hands a connection to, or the daemon whose listener launchd opened. Linux knows only who connected or listened.
//
// Here a connection has a record in memory that all processes share, with the last user of each of its two sockets, and the
// socket itself says which record and which of the two it is (darlingserver/socket-users.h). connect() and listen() hand the
// record's number to the other end beside the user they note (peercred.h).
//
// A process looks at a descriptor once and remembers what it is, so the calls that use one pay for a few loads. Whoever
// closes one that sys_read() or sys_write() had without sys_close() forgets it (close_internal() does).
//
// What can't be told exactly is refused, as before (EOPNOTSUPP): a peer that is no Darwin process, a datagram socket (Linux
// doesn't say that its other end is closed), a connection older than the last SOCKET_USERS_RECORDS, and one that was shut
// down both ways, which Linux doesn't tell from one whose other end is closed (ENOTCONN). A descriptor's knote counts when
// it is new, as in XNU.
#define SOCKUSER_FDS 8192

// What each descriptor is: 0 not known (always safe), 1 no socket with a record, or else the socket's tag
extern uint64_t sockuser_known[SOCKUSER_FDS];

// This process uses fd
void sockuser_use(int fd);
static inline void sockuser_used(int fd)
{
	if ((unsigned int) fd >= SOCKUSER_FDS || __atomic_load_n(&sockuser_known[fd], __ATOMIC_RELAXED) != 1)
		sockuser_use(fd);
}
static inline void sockuser_forget(int fd)
{
	if ((unsigned int) fd < SOCKUSER_FDS)
		__atomic_store_n(&sockuser_known[fd], 0, __ATOMIC_RELAXED);
}

// Unix sockets. Before a connect() and a listen(): the number to hand on (0: none). After: a connect() that succeeded,
// an accept(), a socketpair().
uint64_t sockuser_connects(int fd);
void sockuser_connected(int fd, uint64_t number);
uint64_t sockuser_listens(int fd);
void sockuser_accepted(int fd);
void sockuser_paired(const int sv[2]);
// Before a shutdown()
void sockuser_shutdown(int fd, int how);

void sockuser_postfork_child(void);

// getsockopt(SOL_LOCAL, LOCAL_PEERPID / LOCAL_PEEREPID / LOCAL_PEERTOKEN) on a Unix socket: 0 or a negative BSD errno
long sockuser_get(int fd, int optname, void* optval, int* optlen);

#endif // NETWORK_SOCKUSER_H
