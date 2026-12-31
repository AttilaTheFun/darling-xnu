#ifndef _SIGEXC_H
#define _SIGEXC_H

#include <stdbool.h>

#include "rtsig.h"
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaction.h>

// NOTE: Keep these definitions up to date with lkm/darling/binfmt.c!
// Uses one of the below magic values to toggle the debugging state
#define SIGNAL_SIGEXC_SUSPEND	LINUX_SIGRTMIN
#define SIGNAL_S2C (LINUX_SIGRTMIN + 1)
// A tracer's stop (PT_ATTACHEXC): Linux's SIGSTOP stops a process without running a handler, so a debugger sends
// this instead, and sigexc_handler takes it as a SIGSTOP sent by a process: darlingserver reports it to the
// debugger as a Mach exception (EXC_SOFT_SIGNAL) while the process is traced, and stops the process otherwise.
#define SIGNAL_SIGEXC_STOP (LINUX_SIGRTMIN + 2)
// Interrupts a thread that waits on a descriptor another thread closes (fd_wait.h)
#define SIGNAL_FD_CLOSED (LINUX_SIGRTMIN + 3)

void sigexc_setup(void);

// for PT_SIGEXC to handle this operation synchronously
void darling_sigexc_self(void);
void sigexc_handler(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt);

// Whether sigexc_handler is the Linux handler of this signal once the application has called
// sigaction() for it (as opposed to signals the kernel does not allow handling, and SIGCHLD,
// SIGTTOU and SIGTTIN, whose Linux disposition sigaction() sets itself, because the kernel acts
// on them being ignored: an ignored SIGTTOU lets a background process group call tcsetpgrp(),
// an ignored SIGTTIN makes its read() from the terminal fail with EIO instead of looping).
bool sigexc_handles_signal(int linux_signum);

// Applies the application's disposition of a signal to its sigexc_handler: whether the kernel restarts
// blocking syscalls the handler interrupted (SA_RESTART) and whether it runs the handler on the
// alternate stack (SA_ONSTACK). bsd_flags are the Darwin sigaction() flags; without a handler (SIG_DFL,
// SIG_IGN) they do not matter, as no application code runs and no syscall is interrupted.
void sigexc_set_disposition(int linux_signum, bool has_handler, int bsd_flags);

// An exec resets a signal that has a handler to its default, in Linux as in XNU, and leaves an ignored one ignored.
// Here an ignored signal has a Linux handler too (sigexc_handler, which drops it), so just before the exec it gets
// Linux's own SIG_IGN, which darling_sigexc_self() finds in the new program. bsd_defaults are the signals that go
// back to their default (posix_spawn's POSIX_SPAWN_SETSIGDEF), as Darwin's mask. If the exec fails,
// sigexc_exec_failed() puts back what was there.
struct sigexc_exec_state
{
	unsigned int changed;
	struct linux_sigaction previous[32];
};
void sigexc_exec_begin(unsigned int bsd_defaults, struct sigexc_exec_state* state);
void sigexc_exec_failed(const struct sigexc_exec_state* state);

// Registers an eventfd that counts each delivery of the signal (for kqueue
// signal filters); returns 0 or a negative BSD errno.
int sigexc_kqueue_watch(int linux_signum, int fd);
void sigexc_kqueue_unwatch(int linux_signum, int fd);

// Tells the taps (__darling_sigexc_add_tap()) of a signal. For handlers other than sigexc_handler.
void sigexc_run_taps(int bsd_signum);

// How many guest signal handlers the calling thread has run so far. A blocking Linux syscall that
// returns EINTR was interrupted by a signal the guest sees only if this changed over the call; other
// interruptions (signals that are ignored or dropped, darlingserver's own) are not visible to the guest.
// Only valid once libpthread has registered (bsdthread_registered()).
unsigned long sigexc_handlers_run(void);

// Tells darlingserver that the calling thread has entered a signal handler (dserver_rpc_interrupt_enter()),
// with every other signal that could run a handler blocked until the server has answered.
int sigexc_interrupt_enter(void);

// Gives back the alternate stack Darling took away for a handler that then left by longjmp(), when the
// signal of ctxt interrupted the thread above where that handler started. Every Linux handler that runs
// application handlers calls it first.
void sigexc_unpark_abandoned_altstack(struct linux_ucontext* ctxt);

// Runs the application's handler of a signal (handler_linux_to_bsd()) with the signal mask given, for
// sigexc_handler and for the handler sigaction() installs for SIGCHLD, SIGTTOU and SIGTTIN. Where the
// kernel ran the caller on an alternate stack the application's handler is not to run on (Darling's
// own, or any for a handler without SA_ONSTACK), it runs on the interrupted stack, below its red zone.
void sigexc_run_app_handler(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt,
		const linux_sigset_t* mask);

// Called by sigaltstack() before it replaces the calling thread's alternate stack, so that Darling's
// own stays known (see sigexc_thread_state).
void sigexc_altstack_will_change(void);

// Turns the calling thread's alternate stack, as Linux reports it, into the one the application installed:
// Darling's own is reported as none (SS_DISABLE, no address or size, as for a thread that never installed
// one), and the application's stack, while Darling has taken it away for a handler running on the
// interrupted stack, as still installed.
struct linux_stack;
void sigexc_altstack_app_view(struct linux_stack* stack);

// Says that this thread is about to wait in a call that has this signal mask while it waits, or (NULL) that it no longer
// does: the handler of a signal that ends the wait runs with that mask, not with the one from before the call.
void sigexc_wait_with_mask(const linux_sigset_t* mask);

void sigexc_thread_setup(void);
void sigexc_thread_exit(void);

#endif // _SIGEXC_H
