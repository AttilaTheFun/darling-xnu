#ifndef _FD_WAIT_H
#define _FD_WAIT_H

#include <stdbool.h>
#include <stdint.h>

// XNU wakes a thread that waits in accept, read or recv on a descriptor when another thread closes it
// (fileproc_drain); Linux lets it wait on, holding the socket or pipe open. So each such call is entered in a table
// by its descriptor, and close interrupts those it finds there. (tools/calls/close-wakes.c in juicebox)

// what fd_wait_syscall() returns for a call that a close ended
#define FD_WAIT_CLOSED_SOCKET (-0x7ffe)
#define FD_WAIT_CLOSED_PIPE   (-0x7ffd)

// makes a Linux syscall that may block on fd: its result, or one of the above. With `cancelable`, it is a
// cancellation point (pthread_cancelable_syscall_restart())
long fd_wait_syscall(bool cancelable, int fd, long a2, long a3, long a4, long a5, long a6, int nr);

// what read(), recv() and the like return for such a result of fd's, or for a Linux syscall's error: a BSD errno, or
// 0 for the end
long fd_wait_read_result(int fd, long result);

// before fd is closed: ends the calls that wait on it; one that comes from now on finds fd closed (EBADF), until
// fd_wait_closed(), once Linux has closed it, with what this returned
uint32_t* fd_wait_closing(int fd);
void fd_wait_closed(uint32_t* closing);

// whether a close has ended the calling thread's wait (for the handler of the signal that interrupted it)
bool fd_wait_interrupted(void);

// in a forked child, which has none of its parent's other threads
void fd_wait_postfork_child(void);

#endif // _FD_WAIT_H
