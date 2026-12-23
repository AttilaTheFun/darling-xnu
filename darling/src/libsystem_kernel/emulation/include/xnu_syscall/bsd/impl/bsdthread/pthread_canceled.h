#ifndef PTHREAD_CANCELED_H
#define PTHREAD_CANCELED_H

#include <stdbool.h>

#include <stdint.h>

// The TSD slot __PTK_DARLING_CANCEL_MARKED is shared with darlingserver (see set_thread_handles()).
// darlingserver sets its first byte when it marks the thread for cancellation.
// The thread sets its second byte while it blocks in a cancelable syscall, which tells darlingserver
// to interrupt the syscall (with SIGNAL_SIGEXC_SUSPEND) when it marks the thread.
// The thread keeps its third byte set while it has cancellation disabled (for other threads of the
// process, which read the slot to tell whether the thread is about to act on a mark).
#define PTHREAD_CANCEL_MARKED_BYTE   0
#define PTHREAD_CANCEL_WAITING_BYTE  1
#define PTHREAD_CANCEL_DISABLED_BYTE 2
// The thread sets its fourth byte when a mark has ended an abortable wait (pthread_abortable_syscall()).
#define PTHREAD_CANCEL_ABORTED_BYTE  3
// Its second four bytes hold the thread's Linux ID once it has waited on a descriptor (fd_wait.c).

long sys_pthread_canceled(int action);
bool pthread_testcancel_presyscall(void);

// makes a Linux syscall that blocks at a cancellation point (e.g. a futex wait), so that marking the thread
// for cancellation ends it: if the thread is (or becomes) marked before or while the syscall blocks,
// it returns -LINUX_EINTR, unless cancellation is disabled
long pthread_cancelable_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr);

// like pthread_cancelable_syscall(), for the blocking calls of the BSD syscall layer: if the syscall is
// interrupted but the thread is not to be cancelled and no handler of the guest has run (e.g. cancellation
// is disabled, or the thread has already acted on the cancel), it makes the syscall again
long pthread_cancelable_syscall_restart(long a1, long a2, long a3, long a4, long a5, long a6, int nr);

// makes a Linux syscall that blocks in a wait XNU's thread_abort_safely() ends (a mach_msg receive): the thread's
// mark for cancellation, coming while the syscall blocks, ends it as PTHREAD_SYSCALL_ABORTED; a wait that begins
// after the mark blocks, as on a Mac, until the thread acts on the cancel. Otherwise the syscall's own result
// (-LINUX_EINTR for any other signal)
#define PTHREAD_SYSCALL_ABORTED (-0x7fff)
long pthread_abortable_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr);

// the syscall itself: linux_syscall() that a signal's handler can end, once the byte `marked` is set or the descriptor
// waited on is closed (see pthread_canceled.c)
long linux_syscall_cancelable(long a1, long a2, long a3, long a4, long a5, long a6, int nr, volatile uint8_t* marked);

// for the handler of the signal that darlingserver interrupts a cancelable syscall with:
// takes the interrupted instruction pointer and returns the one to resume at
uintptr_t pthread_cancelable_syscall_interrupted(uintptr_t ip);

#endif // PTHREAD_CANCELED_H
