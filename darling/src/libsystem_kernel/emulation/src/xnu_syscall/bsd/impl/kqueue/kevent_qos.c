#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent_qos.h>

#include <stddef.h>
#include <sys/errno.h>
#include <sys/fcntl.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kqueue.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent64.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <sys/mman.h>

static int default_kq = -1;

extern void* memmove(void* dst, const void* src, __SIZE_TYPE__ n);

static void kevent_qos_to_64(const struct kevent_qos_s *ev, struct kevent64_s* ev64);
static void kevent_64_to_qos(const struct kevent64_s* ev64, struct kevent_qos_s *ev);

#ifndef VARIANT_DYLD
#include <libsimple/lock.h>
#include <pthread/tsd_private.h>

extern bool darling_foreign_libsystem(void);
extern void* darling_foreign_hook(const char* name);

static long kevent_qos_workq_async(const struct kevent_qos_s* changelist, int nchanges,
		struct kevent_qos_s* eventlist, int nevents, unsigned int flags);
#endif

// x86Sim: NOTE_WL_SYNC_IPC knotes (dispatch's sync IPC handoff) only lend the waiter's
// priority to the servicer of a Mach port; there is no priority inheritance here, so they
// are accepted and ignored (failing them makes libdispatch crash)
static int is_sync_ipc(const struct kevent_qos_s* ch)
{
	return ch->filter == EVFILT_WORKLOOP && (ch->fflags & NOTE_WL_SYNC_IPC);
}

static int drop_sync_ipc(const struct kevent_qos_s* changelist, int nchanges, struct kevent_qos_s* out)
{
	int n = 0;
	for (int i = 0; i < nchanges; i++)
		if (!is_sync_ipc(&changelist[i]))
			out[n++] = changelist[i];
	return n;
}

long sys_kevent_qos(int	kq, const struct kevent_qos_s *changelist, int nchanges,
			struct	kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	int rv;
	struct kevent64_s* changelist64 = NULL;
	struct kevent64_s* eventlist64 = NULL;
	struct wq_kevent_data wq_kevent = {};
	struct timespec polling_timeout = {};

	if ((kq == -1) != !!(flags & KEVENT_FLAG_WORKQ))
		return -EINVAL;

	if (changelist != NULL && nchanges > 0)
	{
		struct kevent_qos_s* kept = (struct kevent_qos_s*) __builtin_alloca(nchanges * sizeof(*kept));
		nchanges = drop_sync_ipc(changelist, nchanges, kept);
		changelist = kept;
	}

	if (default_kq == -1)
	{
		default_kq = sys_kqueue();
		sys_fcntl(default_kq, F_SETFD, FD_CLOEXEC);
	}

#ifndef VARIANT_DYLD
	if ((flags & KEVENT_FLAG_WORKQ) && darling_foreign_libsystem())
		return kevent_qos_workq_async(changelist, nchanges, eventlist, nevents, flags);
#endif

	if (changelist != NULL && nchanges > 0)
	{
		int i;

		changelist64 = (struct kevent64_s*) __builtin_alloca(nchanges * sizeof(struct kevent64_s));
		for (i = 0; i < nchanges; i++)
			kevent_qos_to_64(&changelist[i], &changelist64[i]);
	}
	if (eventlist != NULL && nevents > 0)
		eventlist64 = (struct kevent64_s*) __builtin_alloca(nevents * sizeof(struct kevent64_s));
	if (nevents == 0 && (flags & KEVENT_FLAG_WORKQ))
	{
		eventlist = (struct kevent_qos_s*) __builtin_alloca(nevents * sizeof(struct kevent_qos_s));
		nevents = 1;
		eventlist64 = (struct kevent64_s*) __builtin_alloca(nevents * sizeof(struct kevent64_s));
	}

	rv = sys_kevent64(kq, changelist64, nchanges, eventlist64, nevents, flags, (flags & KEVENT_FLAG_IMMEDIATE) ? &polling_timeout : NULL);

	if (rv > 0)
	{
		int i;

		for (i = 0; i < rv; i++)
			kevent_64_to_qos(&eventlist64[i], &eventlist[i]);
	}

	if (flags & KEVENT_FLAG_WORKQ)
	{
		// Pass to workqueue and wait
		wq_kevent.sem = 0;
		wq_kevent.events = eventlist;
		wq_kevent.nevents = rv;

		sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &wq_kevent, 1, 0);
		
		// __simple_printf("waiting for workq processing\n");
		sem_down(&wq_kevent.sem, -1);

		rv = wq_kevent.nevents;
		memmove(eventlist, wq_kevent.events, rv * sizeof(struct kevent_qos_s));
		// __simple_printf("workq done processing, returning %d to caller\n", rv);
	}
	
	return rv;
}


void kevent_qos_to_64(const struct kevent_qos_s *ev, struct kevent64_s* ev64)
{
	ev64->ident = ev->ident;
	ev64->filter = ev->filter;
	ev64->flags = ev->flags;
	ev64->fflags = ev->fflags;
	ev64->data = ev->data;
	ev64->udata = ev->udata;
	ev64->ext[0] = ev->ext[0];
	ev64->ext[1] = ev->ext[1];
}

void kevent_64_to_qos(const struct kevent64_s* ev64, struct kevent_qos_s *ev)
{
	ev->ident = ev64->ident;
	ev->filter = ev64->filter;
	ev->flags = ev64->flags;
	ev->qos = 0;
	ev->fflags = ev64->fflags;
	ev->data = ev64->data;
	ev->udata = ev64->udata;
	ev->ext[0] = ev64->ext[0];
	ev->ext[1] = ev64->ext[1];
	ev->ext[2] = ev->ext[3] = 0;
}

#ifndef VARIANT_DYLD
/*
 * XNU-style kevent workqueue for foreign libSystems (the iOS simulator's
 * libdispatch requires WORKQ_FEATURE_KEVENT):
 *
 * - KEVENT_FLAG_WORKQ calls only register/modify knotes on the process's
 *   workq kqueue and return immediately (with KEVENT_FLAG_ERROR_EVENTS, only
 *   the errors are returned).
 * - A manager thread waits on that kqueue and hands each batch of fired
 *   events to a workqueue thread (WQ_FLAG_THREAD_KEVENT). The changes that
 *   thread passes back with WQOPS_THREAD_KEVENT_RETURN (re-arming etc.) are
 *   applied before waiting again.
 *
 * Batches run in parallel, as XNU runs them (x86Sim, Input 3: see wq_deliver).
 */

#define WQ_KEVENT_BATCH 16
#define WQ_KEVENT_RETURN_MAX 64
// pthread priority for QOS_CLASS_DEFAULT (thread QoS 4), unspecified relative priority
#define WQ_KEVENT_PRIORITY 0x8ff
#define PTHREAD_PRIORITY_EVENT_MANAGER_FLAG 0x02000000

#define WQDBG(...) // __simple_printf(__VA_ARGS__)

static libsimple_once_t wq_manager_once = LIBSIMPLE_ONCE_INITIALIZER;
extern void __simple_fprintf(int fd, const char* format, ...);

static void wl_post_event(uint64_t id, const struct kevent_qos_s* ev);
void wq_dbg_line(const char* what, long a, long b, long c);

// kevent64 has no qos field, so remember each knote's qos (it decides
// whether an event goes to the event manager thread) by (ident, filter, udata)
struct wq_knote_qos
{
	uint64_t ident;
	uint64_t udata;
	int16_t filter;
	bool used;
	// juicebox: also in wq_qos_by_kq (kq_ident != ident)
	bool in_kq;
	// juicebox: the batch in which a thread took its last event, and that batch's run (wq_events_claim); not since it
	// was last enabled. Claimed without a batch: until it is enabled
	bool claimed;
	const struct wq_kevent_data* claimant;
	unsigned claimant_run;
	uint32_t qos;
	// workloop the knote was registered on with kevent_id (0: the workq kqueue)
	uint64_t workloop;
	// x86Sim: its ident in the shared kqueue (wl_kq_ident: a workloop's timers get one of their own)
	uint64_t kq_ident;
	// juicebox: chains of the hash (wq_qos_by_ident; the free list), and of wq_qos_by_kq
	struct wq_knote_qos* next_ident;
	struct wq_knote_qos* next_kq;
};

/*
 * x86Sim (2026-11-13): on XNU every workloop is a kqueue of its own, so libdispatch gives the timers of each workloop
 * and the event manager's the same ident (DISPATCH_TIMER_IDENT). Here all of them are knotes of the one workq
 * kqueue, which has one knote per (ident, filter): re-arming the manager's timer took over the knote a workloop had
 * just armed, and that workloop's timers never fired again until something else re-armed them. PineBoard's startup
 * work then waited 25-30 s (the TV's "hot black" stayed up until the 30 s attention timeout) or for good (a boot
 * stuck black). A timer's ident means nothing to the kernel: a workloop's timer gets its own in the shared kqueue,
 * and its events go back to the workloop with the ident it registered (wq_qos_route).
 */
static uint64_t wl_kq_ident(uint64_t workloop, const struct kevent_qos_s* ch)
{
	if (workloop == 0 || ch->filter != EVFILT_TIMER)
		return ch->ident;
	return 0x7000000000000000ull | ((workloop << 8) & 0x0fffffffffffff00ull) | (ch->ident & 0xff);
}
/*
 * juicebox (2026-12-10): the knotes, in a hash that grows. It was a table of 1024 (WQ_QOS_TABLE_SIZE) searched from
 * end to end for every change and every event, and once it was full a knote went unrecorded and liveness was off for
 * the whole process. A simulator's launchd watches every process with two proc knotes, and has some 900 of them
 * alone by the middle of a boot, besides its ports and timers: the table filled. The event of a knote registered on
 * a workloop but not recorded went to a plain kevent thread instead of the workloop's servicer (the lookup found
 * no workloop), while the servicer, which libdispatch trusts to be the only thread that gets that workloop's events
 * (as on XNU), deleted the knote with EV_DELETE|EV_ENABLE and freed its unote at once: the kevent thread merged the
 * exit event into the freed unote and launchd died of a trap in _dispatch_kevent_merge (juicebox docs/tracing.md).
 * Each knote is in wq_qos_by_ident by its ident and, if its ident in the shared kqueue differs (a workloop's timer),
 * also in wq_qos_by_kq by that, so that a change (which has the registered ident) and an event (which has the
 * kqueue's) both find it, as the table's search did. A knote that cannot be recorded (out of memory) is said so on
 * stderr, and its events are dropped rather than delivered to a thread that does not own them.
 */
#define WQ_QOS_BUCKETS_MIN 1024
#define WQ_QOS_CHUNK (64 * 1024)
static struct wq_knote_qos** wq_qos_by_ident;
static struct wq_knote_qos** wq_qos_by_kq;
static unsigned long wq_qos_nbuckets; // a power of two, or 0 before the first knote
static unsigned long wq_qos_count;
static struct wq_knote_qos* wq_qos_free;
static unsigned long wq_qos_failures;
static libsimple_lock_t wq_qos_lock = LIBSIMPLE_LOCK_INITIALIZER;

static void* wq_qos_mmap(unsigned long size)
{
	void* mem = sys_mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	if ((long) mem < 0 && (long) mem > -4096)
		return NULL;
	return mem;
}

static unsigned long wq_qos_hash(uint64_t ident, int16_t filter)
{
	uint64_t x = ident ^ ((uint64_t) (uint16_t) filter << 48);
	x ^= x >> 33;
	x *= 0xff51afd7ed558ccdull;
	x ^= x >> 33;
	return (unsigned long) x & (wq_qos_nbuckets - 1);
}

static void wq_qos_link_locked(struct wq_knote_qos* e)
{
	unsigned long b = wq_qos_hash(e->ident, e->filter);
	e->next_ident = wq_qos_by_ident[b];
	wq_qos_by_ident[b] = e;
	e->in_kq = e->kq_ident != e->ident;
	if (e->in_kq)
	{
		b = wq_qos_hash(e->kq_ident, e->filter);
		e->next_kq = wq_qos_by_kq[b];
		wq_qos_by_kq[b] = e;
	}
}

static void wq_qos_unlink_locked(struct wq_knote_qos* e)
{
	struct wq_knote_qos** p = &wq_qos_by_ident[wq_qos_hash(e->ident, e->filter)];
	while (*p != e)
		p = &(*p)->next_ident;
	*p = e->next_ident;
	if (e->in_kq)
	{
		p = &wq_qos_by_kq[wq_qos_hash(e->kq_ident, e->filter)];
		while (*p != e)
			p = &(*p)->next_kq;
		*p = e->next_kq;
		e->in_kq = false;
	}
}

// Room for one more knote: the buckets doubled once there are twice as many knotes; false if out of memory
static bool wq_qos_grow_locked(void)
{
	unsigned long n = wq_qos_nbuckets ? wq_qos_nbuckets : WQ_QOS_BUCKETS_MIN;
	unsigned long i;

	if (wq_qos_nbuckets == 0 || wq_qos_count + 1 > 2 * wq_qos_nbuckets)
	{
		struct wq_knote_qos** by_ident;
		struct wq_knote_qos** by_kq;
		struct wq_knote_qos* all = NULL;

		if (wq_qos_nbuckets != 0)
			n = 2 * wq_qos_nbuckets;
		by_ident = wq_qos_mmap(n * sizeof(*by_ident));
		by_kq = by_ident ? wq_qos_mmap(n * sizeof(*by_kq)) : NULL;
		if (by_kq == NULL)
		{
			if (by_ident != NULL)
				sys_munmap(by_ident, n * sizeof(*by_ident));
			// a full chain still works, only slower
			if (wq_qos_nbuckets == 0)
				return false;
		}
		else
		{
			// every knote is in wq_qos_by_ident: take them all from there, and link them again
			for (i = 0; i < wq_qos_nbuckets; i++)
			{
				while (wq_qos_by_ident[i] != NULL)
				{
					struct wq_knote_qos* e = wq_qos_by_ident[i];
					wq_qos_by_ident[i] = e->next_ident;
					e->next_ident = all;
					all = e;
				}
			}
			if (wq_qos_nbuckets != 0)
			{
				sys_munmap(wq_qos_by_ident, wq_qos_nbuckets * sizeof(*wq_qos_by_ident));
				sys_munmap(wq_qos_by_kq, wq_qos_nbuckets * sizeof(*wq_qos_by_kq));
			}
			wq_qos_by_ident = by_ident;
			wq_qos_by_kq = by_kq;
			wq_qos_nbuckets = n;
			while (all != NULL)
			{
				struct wq_knote_qos* e = all;
				all = e->next_ident;
				wq_qos_link_locked(e);
			}
		}
	}

	if (wq_qos_free == NULL)
	{
		struct wq_knote_qos* chunk = wq_qos_mmap(WQ_QOS_CHUNK);
		if (chunk == NULL)
			return false;
		for (i = 0; i < WQ_QOS_CHUNK / sizeof(*chunk); i++)
		{
			chunk[i].next_ident = wq_qos_free;
			wq_qos_free = &chunk[i];
		}
	}
	return true;
}

static struct wq_knote_qos* wq_qos_find_locked(uint64_t ident, int16_t filter, uint64_t udata)
{
	struct wq_knote_qos* by_ident = NULL;
	struct wq_knote_qos* e;

	if (wq_qos_nbuckets == 0)
		return NULL;
	for (e = wq_qos_by_ident[wq_qos_hash(ident, filter)]; e != NULL; e = e->next_ident)
	{
		if (e->ident != ident || e->filter != filter)
			continue;
		if (e->udata == udata)
			return e;
		by_ident = e;
	}
	for (e = wq_qos_by_kq[wq_qos_hash(ident, filter)]; e != NULL; e = e->next_kq)
	{
		if (e->kq_ident != ident || e->filter != filter)
			continue;
		if (e->udata == udata)
			return e;
		by_ident = e;
	}
	return by_ident;
}

static bool wq_knote_live_locked(const struct kevent_qos_s* ev);
static void wq_msg_drop(const struct kevent_qos_s* ev);
static void wq_msgs_sweep(void);

static void wq_qos_remove_locked(struct wq_knote_qos* e)
{
	wq_qos_unlink_locked(e);
	e->used = false;
	e->next_ident = wq_qos_free;
	wq_qos_free = e;
	wq_qos_count--;
}

static void wq_qos_record(const struct kevent_qos_s* ch, uint64_t workloop)
{
	struct wq_knote_qos* e;

	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_find_locked(ch->ident, ch->filter, ch->udata);
	if (e != NULL && e->udata != ch->udata)
		e = NULL;

	if (ch->flags & EV_DELETE)
	{
		// x86Sim: see wq_apply_changes: only called once the delete took effect
		if (e != NULL)
			wq_qos_remove_locked(e);
	}
	else if (ch->flags & EV_ADD)
	{
		uint64_t kq_ident = wl_kq_ident(workloop, ch);
		if (e == NULL)
		{
			if (wq_qos_grow_locked())
			{
				e = wq_qos_free;
				wq_qos_free = e->next_ident;
				e->used = false;
				e->in_kq = false;
				wq_qos_count++;
			}
			else
			{
				wq_qos_failures++;
				__simple_fprintf(2, "kevent workq: out of memory for knote ident=0x%llx filter=%d udata=0x%llx: its events are dropped\n",
					(unsigned long long) ch->ident, ch->filter, (unsigned long long) ch->udata);
			}
		}
		else if (e->ident != ch->ident || e->kq_ident != kq_ident)
			wq_qos_unlink_locked(e);
		if (e != NULL)
		{
			bool relink = !e->used || e->ident != ch->ident || e->kq_ident != kq_ident;
			e->ident = ch->ident;
			e->kq_ident = kq_ident;
			e->filter = ch->filter;
			e->udata = ch->udata;
			e->qos = ch->qos;
			e->claimed = false;
			if (!e->used || workloop != 0)
				e->workloop = workloop;
			e->used = true;
			if (relink)
				wq_qos_link_locked(e);
		}
	}
	else if (e != NULL)
	{
		if (ch->qos != 0)
			e->qos = ch->qos;
		if (ch->flags & EV_ENABLE)
			e->claimed = false;
		else if (ch->flags & EV_DISABLE)
		{
			// (no event of it is on its way: a delete is deferred, as XNU's of any disabled knote)
			e->claimed = true;
			e->claimant = NULL;
		}
	}
	libsimple_lock_unlock(&wq_qos_lock);
}

/*
 * A thread takes these events now, `batch`'s or (NULL) ones it asked for itself: those whose knotes were deleted since
 * are left out. Returns how many are left. (Then wq_msgs_sweep, once no lock is held.)
 *
 * XNU disables an EV_DISPATCH2 knote as the thread that will handle its event picks it up. Until then EV_DELETE deletes
 * the knote, and the event with it; from then on it is deferred (EINPROGRESS), and libdispatch leaves the knote to the
 * thread with the event. Here libkqueue disables the knote when the manager thread reads the event, long before a
 * thread has it. A mach channel disconnecting meanwhile was told that a reply's event was in progress, while the thread
 * with the event left the reply to the disconnection: the reply stayed on the channel's list, every later attempt was
 * deferred too, the disconnection never finished, and every later message on the channel stayed in the process (a
 * simulator's CoreSimulatorBridge after SpringBoard died: every install and launch waited for ever). The same is
 * possible while the thread has the event, for microseconds on XNU but far longer here. So a knote remembers which
 * thread's batch has its event, and wq_apply_changes defers a delete only while that thread is still at it: before,
 * the event goes with the knote, and afterwards there is none that anyone could still handle.
 *
 * A workloop's events are its servicer's from when it is bound (wl_bind_locked), not from when its thread starts: with
 * the last of them deleted in between, libdispatch could free the workloop that the thread is about to start on.
 */
static int wq_events_claim(struct kevent_qos_s* events, int n, const struct wq_kevent_data* batch)
{
	int i, kept = 0;

	for (i = 0; i < n; i++)
	{
		bool live = true;
		if (events[i].filter != EVFILT_WORKLOOP && !(events[i].flags & EV_ERROR))
		{
			libsimple_lock_lock(&wq_qos_lock);
			live = wq_knote_live_locked(&events[i]);
			if (live)
			{
				struct wq_knote_qos* e = wq_qos_find_locked(events[i].ident, events[i].filter, events[i].udata);
				e->claimed = true;
				e->claimant = batch;
				e->claimant_run = batch != NULL ? batch->run : 0;
			}
			libsimple_lock_unlock(&wq_qos_lock);
		}
		if (!live)
			wq_msg_drop(&events[i]);
		else if (kept++ != i)
			events[kept - 1] = events[i];
	}
	return kept;
}

int wq_batch_claim(struct wq_kevent_data* batch)
{
	if (batch->run != 0 && !batch->workloop) // (wq_deliver's)
	{
		batch->nevents = wq_events_claim(batch->events, batch->nevents, batch);
		wq_msgs_sweep();
	}
	return batch->nevents;
}

static unsigned wq_batch_new_run(void)
{
	static unsigned runs;
	unsigned run;
	while ((run = __atomic_add_fetch(&runs, 1, __ATOMIC_RELAXED)) == 0);
	return run;
}

// Whether no thread is at work on the event of this deferred delete's knote: then the knote is forgotten here, and with
// it an event that no thread has taken yet (see wq_events_claim)
static bool wq_qos_delete_unclaimed(const struct kevent_qos_s* ch)
{
	struct wq_knote_qos* e;
	bool unclaimed = false;

	libsimple_lock_lock(&wq_qos_lock);
	e = wq_qos_find_locked(ch->ident, ch->filter, ch->udata);
	if (e != NULL && e->udata == ch->udata && (!e->claimed || (e->claimant != NULL
			&& __atomic_load_n(&e->claimant->run, __ATOMIC_ACQUIRE) != e->claimant_run)))
	{
		wq_qos_remove_locked(e);
		unclaimed = true;
	}
	libsimple_lock_unlock(&wq_qos_lock);
	return unclaimed;
}

/*
 * x86Sim: is the knote an event was copied out for still registered? The manager thread
 * copies events out of libkqueue (for Mach ports that is when darlingserver hands over the
 * message, or a fake EV_VANISHED once the receive right is destroyed) and only then queues
 * them for a servicer. A knote deleted in between must not get the event: XNU drops a
 * deleted knote's activation with it. Delivered anyway, libdispatch merged it into a freed
 * unote ("API MISUSE: Resurrection of an object", backboardd) or into a mach channel it had
 * disconnected and whose port it had destroyed ("Unexpected EV_VANISHED", Spotlight): libxpc
 * cancels a connection (EV_DELETE succeeds), destroys the port, darlingserver reports it
 * vanished to the still-open kqchan, the manager reads that before the close is seen...
 * juicebox: a knote that is not recorded is not live (there is no table to overflow).
 * Called with wq_qos_lock held.
 */
static bool wq_knote_live_locked(const struct kevent_qos_s* ev)
{
	struct wq_knote_qos* e;

	e = wq_qos_find_locked(ev->ident, ev->filter, ev->udata);
	if (e == NULL)
		return false;
	return !(ev->flags & EV_UDATA_SPECIFIC) || e->udata == ev->udata;
}

static bool wq_knote_live(const struct kevent_qos_s* ev)
{
	bool live;
	libsimple_lock_lock(&wq_qos_lock);
	live = wq_knote_live_locked(ev);
	libsimple_lock_unlock(&wq_qos_lock);
	return live;
}

/*
 * The event's qos and workloop, as its knote was registered, and its ident as registered (wl_kq_ident); false if
 * its knote is not live (see wq_knote_live_locked). juicebox: one look under the lock: checked apart, a knote
 * deleted between the two came out live but with no workloop, and its event went to a plain kevent thread.
 */
static bool wq_qos_route(struct kevent_qos_s* ev, uint64_t* workloop)
{
	struct wq_knote_qos* e;
	bool live = false;

	*workloop = 0;
	ev->qos = 0;
	libsimple_lock_lock(&wq_qos_lock);
	if (wq_knote_live_locked(ev))
	{
		e = wq_qos_find_locked(ev->ident, ev->filter, ev->udata);
		ev->qos = e->qos;
		*workloop = e->workloop;
		ev->ident = e->ident; // x86Sim: as registered (wl_kq_ident)
		live = true;
	}
	else if (wq_qos_failures != 0 && (ev->flags & EV_UDATA_SPECIFIC))
		__simple_fprintf(2, "kevent workq: dropped an event of a knote not recorded: ident=0x%llx filter=%d udata=0x%llx\n",
			(unsigned long long) ev->ident, ev->filter, (unsigned long long) ev->udata);
	libsimple_lock_unlock(&wq_qos_lock);
	return live;
}

// Apply a changelist to the workq kqueue; with `receipts`, errors come back in it
static int wq_apply_changes(const struct kevent_qos_s* changelist, int nchanges, struct kevent64_s* receipts, uint64_t workloop)
{
	struct kevent64_s* ch64 = __builtin_alloca(nchanges * sizeof(struct kevent64_s));
	struct kevent64_s* rc = receipts ? receipts : __builtin_alloca(nchanges * sizeof(struct kevent64_s));
	struct timespec zero = {};
	int i, nr;

	for (i = 0; i < nchanges; i++)
	{
		if (!(changelist[i].flags & EV_DELETE))
			wq_qos_record(&changelist[i], workloop);
		kevent_qos_to_64(&changelist[i], &ch64[i]);
		ch64[i].ident = wl_kq_ident(workloop, &changelist[i]); // x86Sim
		ch64[i].flags |= EV_RECEIPT;
		if (changelist[i].filter == EVFILT_TIMER)
			wq_dbg_line("timer-change", (long) changelist[i].ident, ((long) (uint16_t) changelist[i].flags << 32) | changelist[i].fflags, (long) changelist[i].data);
	}
	nr = sys_kevent64(default_kq, ch64, nchanges, rc, nchanges, 0, &zero);
	// x86Sim: receipts carry the ident the caller registered (wl_kq_ident)
	for (i = 0; i < nr && i < nchanges; i++)
		if (rc[i].ident == ch64[i].ident && ch64[i].ident != changelist[i].ident)
			rc[i].ident = changelist[i].ident;
	// a delete is deferred only while a thread is at work on the knote's event (see wq_events_claim)
	for (i = 0; i < nr && i < nchanges; i++)
	{
		struct kevent64_s again, gone;
		if (!(changelist[i].flags & EV_DELETE) || !(rc[i].flags & EV_ERROR) || rc[i].data != EINPROGRESS
				|| !wq_qos_delete_unclaimed(&changelist[i]))
			continue;
		again = ch64[i];
		again.flags |= EV_ENABLE;
		sys_kevent64(default_kq, &again, 1, &gone, 1, 0, &zero);
		rc[i].data = 0;
	}
	// x86Sim: a knote stays live until its delete succeeds (or it is not there at all): a
	// deferred delete (EINPROGRESS) still has its in-flight event to deliver
	for (i = 0; i < nchanges; i++)
	{
		if (!(changelist[i].flags & EV_DELETE) || nr < 0)
			continue;
		if (i < nr && (rc[i].flags & EV_ERROR) && rc[i].data != 0 && rc[i].data != ENOENT)
			continue;
		wq_qos_record(&changelist[i], workloop);
	}
	// callers without receipts get no results, as before
	return receipts == NULL && nr > 0 ? 0 : nr;
}

// x86Sim (Input 3): batches run asynchronously. The manager handed a batch to a workqueue thread and waited for it
// to return before it looked at the kqueue again, so while one kevent thread's handler blocked, no other event of the
// process was delivered. A handler that blocks on something only another event brings deadlocked the process: an
// iPad SpringBoard's kevent thread waited in a dispatch_sync on a workloop whose servicer was rendering a killed
// app's switcher snapshot, which waited in -[MTLSimCommandBuffer waitUntilCompleted] for metalhostd's "completed"
// message; that message (and every later one: touches, launches, SBS calls) sat queued on its port, its kqchan
// notification sent but never read. XNU requests a thread per batch and never waits for one. Now each batch gets
// a slot and the changes come back on the returning thread (wq_batch_returned), as workloop batches do; knotes
// stay quiet meanwhile as before (EV_DISPATCH / EV_ONESHOT / EV_CLEAR, the event manager runs one at a time:
// wq_mgr_claim). With every slot in use the manager waits for one as it waited for each batch before.
#define WQ_BATCH_SLOTS 48
struct wq_batch_slot
{
	struct wq_kevent_data data;
	struct kevent_qos_s events[WQ_KEVENT_RETURN_MAX];
	bool used;
};
static struct wq_batch_slot wq_batch_slots[WQ_BATCH_SLOTS];
static libsimple_lock_t wq_batch_lock = LIBSIMPLE_LOCK_INITIALIZER;
static int wq_batch_free_sem = WQ_BATCH_SLOTS;

/*
 * A mach port event's message (ext[1] bytes at ext[0]) is in its knote's receive buffer: libkqueue receives there when
 * the caller gives no data area, and this workqueue gives none. The thread the event is handed to reads it later, and
 * the knote's next message could replace it meanwhile, or the buffer be freed with a deleted knote: one message was
 * then handled twice (its rights released twice) and another never. XNU receives into the servicing thread's own data
 * area. So the manager copies the message before its next kevent call (wq_msg_copy); the copy belongs to the batch the
 * event is handed in (wq_msgs_hand) until the thread returns that batch (wq_msgs_returned), or the event is dropped
 * before (wq_msg_drop). After x86Sim's e1833048 (x86sim#765); the buffers are kept for later messages here.
 */
#define WQ_MSG_KEEP (64 * 1024) // a larger buffer is unmapped once it's done with
struct wq_msg
{
	void* buf;
	unsigned long size;
	const struct wq_kevent_data* owner;
	bool used;
	bool dropped; // no thread will have it: wq_msgs_sweep
};
static int wq_msgs_dropped;
static struct wq_msg* wq_msgs;
static int wq_msgs_cap;
static libsimple_lock_t wq_msgs_lock = LIBSIMPLE_LOCK_INITIALIZER;

static bool wq_msg_is(const struct kevent_qos_s* ev)
{
	return ev->filter == EVFILT_MACHPORT && ev->fflags == 0 /* MACH_MSG_SUCCESS */ && ev->ext[0] != 0 && ev->ext[1] != 0;
}

// A message that no thread will be handed was received all the same: its reply right must go (its sender then hears that
// there will be no reply), as it does on XNU, where the message stays in its port and goes with it. Messages with
// descriptors are not received here (MACH_RCV_TOO_LARGE).
static void wq_msg_give_up(const mach_msg_header_t* hdr)
{
	extern kern_return_t mach_port_deallocate(mach_port_t, mach_port_t);

	if (hdr->msgh_remote_port != MACH_PORT_NULL && hdr->msgh_remote_port != MACH_PORT_DEAD)
		mach_port_deallocate(mach_task_self(), hdr->msgh_remote_port);
	if (hdr->msgh_voucher_port != MACH_PORT_NULL && MACH_MSGH_BITS_VOUCHER(hdr->msgh_bits) != 0)
		mach_port_deallocate(mach_task_self(), hdr->msgh_voucher_port);
}

static void wq_msg_free_locked(struct wq_msg* msg)
{
	msg->used = false;
	msg->dropped = false;
	msg->owner = NULL;
	if (msg->size > WQ_MSG_KEEP)
	{
		sys_munmap(msg->buf, msg->size);
		msg->buf = NULL;
		msg->size = 0;
	}
}

// The manager, before its next kevent call
static void wq_msg_copy(struct kevent_qos_s* ev)
{
	unsigned long size = (unsigned long) ev->ext[1];
	struct wq_msg* msg = NULL;
	int i;

	if (!wq_msg_is(ev))
		return;
	libsimple_lock_lock(&wq_msgs_lock);
	// a free entry whose buffer is large enough, else one without a buffer
	for (i = 0; i < wq_msgs_cap; i++)
	{
		if (wq_msgs[i].used)
			continue;
		if (wq_msgs[i].size >= size)
		{
			msg = &wq_msgs[i];
			break;
		}
		if (msg == NULL && wq_msgs[i].buf == NULL)
			msg = &wq_msgs[i];
	}
	if (msg == NULL)
	{
		int cap = wq_msgs_cap ? wq_msgs_cap * 2 : 128;
		struct wq_msg* grown = wq_qos_mmap(cap * sizeof(*grown));
		if (grown != NULL)
		{
			if (wq_msgs != NULL)
			{
				memcpy(grown, wq_msgs, wq_msgs_cap * sizeof(*grown));
				sys_munmap(wq_msgs, wq_msgs_cap * sizeof(*grown));
			}
			msg = &grown[wq_msgs_cap];
			wq_msgs = grown;
			wq_msgs_cap = cap;
		}
	}
	if (msg != NULL && msg->buf == NULL)
	{
		unsigned long room = (size + 0x3fff) & ~0x3ffful;
		msg->buf = wq_qos_mmap(room);
		if (msg->buf != NULL)
			msg->size = room;
		else
			msg = NULL;
	}
	if (msg != NULL)
	{
		msg->used = true;
		msg->owner = NULL;
		memcpy(msg->buf, (const void*) (uintptr_t) ev->ext[0], size);
		ev->ext[0] = (uint64_t) (uintptr_t) msg->buf;
	}
	libsimple_lock_unlock(&wq_msgs_lock);
	if (msg == NULL)
		__simple_printf("kevent workq: no memory to copy a mach message\n");
}

// An event that no thread will be handed: its message is given up by wq_msgs_sweep
static void wq_msg_drop(const struct kevent_qos_s* ev)
{
	int i;

	if (!wq_msg_is(ev))
		return;
	libsimple_lock_lock(&wq_msgs_lock);
	for (i = 0; i < wq_msgs_cap; i++)
	{
		if (wq_msgs[i].used && !wq_msgs[i].dropped && wq_msgs[i].buf == (void*) (uintptr_t) ev->ext[0])
		{
			wq_msgs[i].dropped = true;
			wq_msgs[i].owner = NULL;
			__atomic_add_fetch(&wq_msgs_dropped, 1, __ATOMIC_RELAXED);
			break;
		}
	}
	libsimple_lock_unlock(&wq_msgs_lock);
}

// Gives up the dropped messages, each once. Called with no lock held: giving up a right is a call to the server
static void wq_msgs_sweep(void)
{
	while (__atomic_load_n(&wq_msgs_dropped, __ATOMIC_RELAXED) > 0)
	{
		mach_msg_header_t hdr;
		bool found = false;
		int i;

		libsimple_lock_lock(&wq_msgs_lock);
		for (i = 0; i < wq_msgs_cap && !found; i++)
		{
			if (!wq_msgs[i].used || !wq_msgs[i].dropped)
				continue;
			memcpy(&hdr, wq_msgs[i].buf, sizeof(hdr));
			wq_msg_free_locked(&wq_msgs[i]);
			__atomic_sub_fetch(&wq_msgs_dropped, 1, __ATOMIC_RELAXED);
			found = true;
		}
		libsimple_lock_unlock(&wq_msgs_lock);
		if (!found)
			return;
		wq_msg_give_up(&hdr);
	}
}

// The copies of the messages of events handed to the thread of `owner` are its until it returns that batch
static void wq_msgs_hand(const struct kevent_qos_s* events, int n, const struct wq_kevent_data* owner)
{
	int i, m;

	for (i = 0; i < n && !wq_msg_is(&events[i]); i++);
	if (i == n)
		return;
	libsimple_lock_lock(&wq_msgs_lock);
	for (; i < n; i++)
	{
		if (!wq_msg_is(&events[i]))
			continue;
		for (m = 0; m < wq_msgs_cap; m++)
		{
			if (wq_msgs[m].used && wq_msgs[m].owner == NULL && wq_msgs[m].buf == (void*) (uintptr_t) events[i].ext[0])
			{
				wq_msgs[m].owner = owner;
				break;
			}
		}
	}
	libsimple_lock_unlock(&wq_msgs_lock);
}

// The thread returned its batch: it is done with the messages
static void wq_msgs_returned(const struct wq_kevent_data* owner)
{
	int i;

	libsimple_lock_lock(&wq_msgs_lock);
	for (i = 0; i < wq_msgs_cap; i++)
		if (wq_msgs[i].used && wq_msgs[i].owner == owner)
			wq_msg_free_locked(&wq_msgs[i]);
	libsimple_lock_unlock(&wq_msgs_lock);
}

static void wq_batch_returned(struct wq_kevent_data* data)
{
	struct wq_batch_slot* slot = (struct wq_batch_slot*) ((char*) data - offsetof(struct wq_batch_slot, data));
	int n = data->nevents;
	__atomic_store_n(&data->run, 0, __ATOMIC_RELEASE);
	WQDBG("kevent thread returned %d changes\n", n);
	wq_msgs_returned(data);
	if (n > WQ_KEVENT_RETURN_MAX)
	{
		__simple_printf("kevent workq: %d returned changes, only %d applied\n", n, WQ_KEVENT_RETURN_MAX);
		n = WQ_KEVENT_RETURN_MAX;
	}
	if (n > 0)
		wq_apply_changes(slot->events, n, NULL, 0);
	libsimple_lock_lock(&wq_batch_lock);
	slot->used = false;
	libsimple_lock_unlock(&wq_batch_lock);
	sem_up(&wq_batch_free_sem);
}

// Hand one batch to a workqueue thread; its changes are applied when it returns
static void wq_deliver(struct kevent_qos_s* events, int n, int priority)
{
	struct wq_batch_slot* slot = NULL;
	int i, m = 0;

	if (wq_batch_free_sem <= 0)
		wq_dbg_line("deliver-wait-slot", n, priority, wq_batch_free_sem);
	sem_down(&wq_batch_free_sem, -1);
	libsimple_lock_lock(&wq_batch_lock);
	for (i = 0; i < WQ_BATCH_SLOTS; i++)
	{
		if (!wq_batch_slots[i].used)
		{
			slot = &wq_batch_slots[i];
			slot->used = true;
			break;
		}
	}
	libsimple_lock_unlock(&wq_batch_lock);

	for (i = 0; i < n; i++)
	{
		if (wq_knote_live(&events[i])) // x86Sim: deleted meanwhile (see wq_knote_live_locked)
			slot->events[m++] = events[i];
		else
			wq_msg_drop(&events[i]);
	}
	wq_msgs_sweep();
	if (m == 0)
	{
		libsimple_lock_lock(&wq_batch_lock);
		slot->used = false;
		libsimple_lock_unlock(&wq_batch_lock);
		sem_up(&wq_batch_free_sem);
		return;
	}

	slot->data = (struct wq_kevent_data) {
		.events = slot->events,
		.nevents = m,
		.sem = 0,
		.capacity = WQ_KEVENT_RETURN_MAX,
		.returned = wq_batch_returned,
		.run = wq_batch_new_run(),
	};
	wq_msgs_hand(slot->events, m, &slot->data);
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &slot->data, 1, priority);
}

extern void sigexc_setup2(void);
extern long sys_open(const char* filename, int flags, unsigned int mode);
extern long sys_getpid(void);
extern void __simple_fprintf(int fd, const char* format, ...);

// x86Sim (debug): if /private/var/tmp/x86sim-wqdbg exists, the manager logs the events it receives to
// /private/tmp/x86sim-wqmgr.<pid>.log: the first 300, then one in 20000 (finds a knote that fires nonstop)
static int wq_dbg_fd = -2;
static unsigned long wq_dbg_n;
static void wq_dbg_event(const struct kevent64_s* ev, bool live, uint32_t qos, uint64_t workloop)
{
	if (wq_dbg_fd == -2)
	{
		int probe = sys_open("/private/var/tmp/x86sim-wqdbg", O_RDONLY, 0);
		wq_dbg_fd = -1;
		if (probe >= 0)
		{
			char path[64];
			close_internal(probe);
			__simple_sprintf(path, "/private/tmp/x86sim-wqmgr.%d.log", (int) sys_getpid());
			wq_dbg_fd = sys_open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
		}
	}
	if (wq_dbg_fd < 0 || ev == NULL)
		return;
	wq_dbg_n++;
	if (wq_dbg_n > 20000)
		return;
	struct { long s; long ns; } ts = {0, 0};
	LINUX_SYSCALL(__NR_clock_gettime, 0 /* CLOCK_REALTIME */, &ts);
	__simple_fprintf(wq_dbg_fd, "%ld.%ld ev #%lu ident=%llx filter=%d flags=0x%x fflags=0x%x data=%lld udata=%llx ext0=%llx ext1=%llx live=%d qos=0x%x wl=%llx\n",
		ts.s, ts.ns / 1000000 + 1000, wq_dbg_n, (unsigned long long) ev->ident, ev->filter, ev->flags, ev->fflags, (long long) ev->data,
		(unsigned long long) ev->udata, (unsigned long long) ev->ext[0], (unsigned long long) ev->ext[1], live, qos,
		(unsigned long long) workloop);
}

// x86Sim (debug, same switch): one timestamped line (ms field is 1000 + ms)
void wq_dbg_line(const char* what, long a, long b, long c)
{
	if (wq_dbg_fd == -2)
		wq_dbg_event(NULL, false, 0, 0);
	if (wq_dbg_fd < 0)
		return;
	struct { long s; long ns; } ts = {0, 0};
	LINUX_SYSCALL(__NR_clock_gettime, 0 /* CLOCK_REALTIME */, &ts);
	__simple_fprintf(wq_dbg_fd, "%ld.%ld %s %lx %lx %lx\n", ts.s, ts.ns / 1000000 + 1000, what, a, b, c);
}

static void* wq_kevent_manager(void* unused)
{
	struct kevent64_s ev64[WQ_KEVENT_BATCH];
	struct kevent_qos_s mgr[WQ_KEVENT_BATCH], work[WQ_KEVENT_BATCH];

	// This thread is created from inside a syscall and inherits its signal mask.
	// darlingserver interrupts a thread with SIGNAL_S2C when it needs the process to
	// act for it (e.g. map out-of-line data of a Mach message this thread receives
	// through a kqueue); blocked, that deadlocks the server and the process.
	sigexc_setup2();

	for (;;)
	{
		int i, nmgr = 0, nwork = 0;
		int n = sys_kevent64(default_kq, NULL, 0, ev64, WQ_KEVENT_BATCH, 0, NULL);
		if (n <= 0)
		{
			if (n < 0 && n != -EINTR)
				__simple_printf("wq_kevent_manager: kevent64 failed: %d\n", n);
			continue;
		}

		for (i = 0; i < n; i++)
		{
			struct kevent_qos_s ev;
			uint64_t workloop;
			kevent_64_to_qos(&ev64[i], &ev);
			// x86Sim: drop events of knotes deleted since the copyout (see wq_knote_live_locked)
			if (!wq_qos_route(&ev, &workloop))
			{
				wq_dbg_event(&ev64[i], false, 0, 0);
				if (wq_msg_is(&ev)) // (in the knote's buffer, not copied yet)
					wq_msg_give_up((const mach_msg_header_t*) (uintptr_t) ev.ext[0]);
				continue;
			}
			wq_dbg_event(&ev64[i], true, ev.qos, workloop);
			wq_msg_copy(&ev);
			if (workloop != 0)
			{
				wl_post_event(workloop, &ev);
				continue;
			}
			WQDBG("manager: event ident=%llu filter=%d flags=0x%x qos=0x%x\n", (unsigned long long) ev.ident, ev.filter, ev.flags, ev.qos);
			if (ev.qos & PTHREAD_PRIORITY_EVENT_MANAGER_FLAG)
				mgr[nmgr++] = ev;
			else
				work[nwork++] = ev;
		}

		if (nmgr > 0)
			wq_deliver(mgr, nmgr, PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
		if (nwork > 0)
			wq_deliver(work, nwork, WQ_KEVENT_PRIORITY);
	}
	return NULL;
}

static void wq_start_manager(void* context)
{
	int (*create)(void** thread, const void* attr, void* (*start)(void*), void* arg)
		= darling_foreign_hook("pthread_create");
	void* thread;

	if (create == NULL || create(&thread, NULL, wq_kevent_manager, NULL) != 0)
		__simple_printf("kevent workq: failed to start the manager thread\n");
}

static long kevent_qos_workq_async(const struct kevent_qos_s* changelist, int nchanges,
		struct kevent_qos_s* eventlist, int nevents, unsigned int flags)
{
	struct timespec zero = {};
	int i, nout = 0;

	libsimple_once(&wq_manager_once, wq_start_manager, NULL);
	WQDBG("workq kevent: nchanges=%d nevents=%d flags=0x%x\n", nchanges, nevents, flags);

	if (changelist != NULL && nchanges > 0)
	{
		// EV_RECEIPT makes every change produce a result, so no ready event is consumed here
		struct kevent64_s* rc64 = __builtin_alloca(nchanges * sizeof(struct kevent64_s));
		int nr = wq_apply_changes(changelist, nchanges, rc64, 0);

		if (nr < 0)
			return nr;

		for (i = 0; i < nr; i++)
		{
			if (!(rc64[i].flags & EV_ERROR) || rc64[i].data == 0)
				continue;
			if (eventlist == NULL || nout >= nevents)
				return -rc64[i].data;
			kevent_64_to_qos(&rc64[i], &eventlist[nout++]);
		}
	}

	// Only errors were requested, or the thread is about to park: events go to the manager
	if (flags & (KEVENT_FLAG_ERROR_EVENTS | KEVENT_FLAG_PARKING))
		return nout;

	if (eventlist != NULL && nevents > nout)
	{
		struct kevent64_s* ev64 = __builtin_alloca((nevents - nout) * sizeof(struct kevent64_s));
		int n = sys_kevent64(default_kq, NULL, 0, ev64, nevents - nout, 0, &zero);

		int first = nout;
		for (i = 0; i < n; i++)
			kevent_64_to_qos(&ev64[i], &eventlist[nout++]);
		nout = first + wq_events_claim(&eventlist[first], nout - first, NULL);
	}
	return nout;
}
#endif

extern long sys_open(const char* filename, int flags, unsigned int mode);
extern void __simple_fprintf(int fd, const char* format, ...);

#ifndef VARIANT_DYLD
/*
 * x86Sim: workloop kqueues (kevent_id, KEVENT_FLAG_WORKLOOP) for foreign
 * libSystems. libdispatch drives every serial queue hierarchy through one.
 *
 * Emulated subset, following XNU's kern_event.c:
 * - NOTE_WL_THREAD_REQUEST knotes (with debounce): while one exists, or events
 *   are queued, and no thread is servicing the workloop, a workqueue thread is
 *   started with WQ_FLAG_THREAD_WORKLOOP. Its batch is the thread request event
 *   followed by the queued events; the workloop id sits just before the batch.
 * - Other filters are registered on the workq kqueue and tagged with their
 *   workloop; the manager thread queues their events on it.
 * - Sync knotes (dispatch_sync): NOTE_WL_SYNC_WAIT blocks until the knote is
 *   woken by NOTE_WL_SYNC_WAKE (which with EV_ADD may create it already woken)
 *   or deleted; the knote lives until EV_DELETE. No priority inheritance or
 *   ownership tracking.
 * A servicer that calls kevent_id with an event list receives queued events.
 */
// x86Sim: 256 was too few: Maps has some 500 workloops with a thread request or a servicer at once as it starts
// (one for each of its XPC connections and queues), kevent_id answered the 257th with ENOMEM, and libdispatch
// stops the process on that (_dispatch_event_loop_poke, "unexpected error from kernel"). An entry that is not
// touched costs no memory.
#define WL_MAX 2048
// The most events a servicer is started with (what is over stays queued for the next). The queue itself has no limit,
// as XNU's has none: an event that found it full was dropped, and its knote, disabled until libdispatch answers the
// event, never fired again. 90 processes killed at once were enough for launchd's to overflow, and every lookup in the
// user's session then waited for ever.
#define WL_EVENTS 64
// (a dispatch_sync that found no entry got ENOMEM, on which libdispatch stops the process)
#define WL_WAITERS 4096
// macOS 27's libdispatch sets this bit, in no published header, on the NOTE_WL_SYNC_WAKE | NOTE_WL_DISCOVER_OWNER it
// makes for a thread that owns an inner queue of the workloop's, found in that queue's state. That thread may not own
// the workloop, nor have waited for it yet: it is told of for its priority alone, and nothing is handed to it.
#define NOTE_WL_INNER_OWNER 0x200

struct wl_batch
{
	uint64_t id; // libpthread reads keventlist[-1]
	struct kevent_qos_s events[WL_EVENTS + 1];
};

struct workloop
{
	uint64_t id;
	bool used;
	bool servicing;
	bool has_request;
	// x86Sim: as in XNU the thread request knote is EV_CLEAR: delivering it to a
	// servicer consumes it until it is touched again (EV_ADD/EV_ENABLE). It was
	// redelivered on every bind, waking servicers for a workloop nobody enqueued.
	bool request_active;
	// x86Sim: kqwl_owner: port name (low 2 bits masked) of the thread that owns the
	// workloop (uncontended dispatch_sync), learnt from NOTE_WL_DISCOVER_OWNER and
	// cleared by NOTE_WL_END_OWNERSHIP from that thread. No servicer runs while set.
	uint32_t owner;
	struct kevent_qos_s request;
	int npending, pending_room;
	struct kevent_qos_s* pending; // grown as needed (wl_room_locked); kept when the entry is taken for another id
	struct wq_kevent_data data;
	struct wl_batch batch;
};

struct wl_waiter
{
	uint64_t workloop, ident;
	bool used, woken;
	bool blocked, deleted; // a thread waits on it; EV_DELETE came meanwhile
	int sem;
};

static struct workloop wl_table[WL_MAX];
static struct wl_waiter wl_waiters[WL_WAITERS];
static int wl_waiters_top; // no entry from here on has been used
static libsimple_lock_t wl_lock = LIBSIMPLE_LOCK_INITIALIZER;
static int wl_log_fd = -1;

extern long sys_getpid(void);

// One log per process: /private/tmp/x86sim-workloop.<pid>.log
#define WLLOG(...) do { \
		if (wl_log_fd < 0) { \
			char wl_log_path[64]; \
			__simple_sprintf(wl_log_path, "/private/tmp/x86sim-workloop.%d.log", (int) sys_getpid()); \
			wl_log_fd = sys_open(wl_log_path, O_WRONLY | O_CREAT | O_APPEND, 0644); \
		} \
		__simple_fprintf(wl_log_fd, __VA_ARGS__); \
	} while (0)

static void wl_returned(struct wq_kevent_data* data);

// mach_port_name_t of a thread as libdispatch stores it in dq_state, low 2 bits masked
static uint32_t wl_port_mask(uint64_t name)
{
	return (uint32_t) name & ~0x3u;
}

static uint32_t wl_self(void)
{
	return wl_port_mask((uintptr_t) _pthread_getspecific_direct(_PTHREAD_TSD_SLOT_MACH_THREAD_SELF));
}

// x86Sim (debug): with /private/var/tmp/x86sim-wqdbg, the workloop trace goes to the same timestamped log
static char wl_trace_buf[256];
#define WLTRACE(...) do { \
		__simple_snprintf(wl_trace_buf, sizeof(wl_trace_buf), __VA_ARGS__); \
		wq_dbg_line(wl_trace_buf, 0, 0, 0); \
	} while (0)

static struct workloop* wl_get_locked(uint64_t id)
{
	struct workloop* free_slot = NULL;
	int i;

	// x86Sim: workloops were never freed, so a process that made more than WL_MAX of
	// them over its life (backboardd: an XPC connection, and so a workloop, per Metal
	// reconnect) got ENOMEM from kevent_id, and libdispatch crashed in
	// _dispatch_event_loop_poke ("Unexpected error from kernel"). An idle entry (not
	// serviced, no thread request, no queued events) is the same as no entry, so its
	// slot can be taken by another id; the next use of its own id starts it afresh.
	for (i = 0; i < WL_MAX; i++)
	{
		struct workloop* wl = &wl_table[i];
		if (wl->used && wl->id == id)
			return wl;
		if (free_slot == NULL && (!wl->used || (!wl->servicing && !wl->has_request && wl->npending == 0 && !wl->owner)))
			free_slot = wl;
	}
	if (free_slot == NULL)
	{
		WLLOG("workloop table full (id 0x%llx)\n", (unsigned long long) id);
		return NULL;
	}
	free_slot->id = id;
	free_slot->used = true;
	free_slot->servicing = false;
	free_slot->has_request = false;
	free_slot->request_active = false;
	free_slot->owner = 0;
	free_slot->npending = 0;
	return free_slot;
}

// Room for `more` queued events; false if out of memory
static bool wl_room_locked(struct workloop* wl, int more)
{
	int room = wl->pending_room ? wl->pending_room : WL_EVENTS;
	struct kevent_qos_s* pending;

	if (wl->npending + more <= wl->pending_room)
		return true;
	while (room < wl->npending + more)
		room *= 2;
	pending = wq_qos_mmap(room * sizeof(*pending));
	if (pending == NULL)
	{
		WLLOG("workloop 0x%llx: no memory for %d events\n", (unsigned long long) wl->id, room);
		return false;
	}
	if (wl->pending != NULL)
	{
		memmove(pending, wl->pending, wl->npending * sizeof(*pending));
		sys_munmap(wl->pending, wl->pending_room * sizeof(*pending));
	}
	wl->pending = pending;
	wl->pending_room = room;
	return true;
}

// The first `n` queued events, moved to `events`
static void wl_take_locked(struct workloop* wl, struct kevent_qos_s* events, int n)
{
	if (n == 0)
		return;
	memmove(events, wl->pending, n * sizeof(struct kevent_qos_s));
	memmove(wl->pending, &wl->pending[n], (wl->npending - n) * sizeof(struct kevent_qos_s));
	wl->npending -= n;
}

// Called with wl_lock held. Returns true if the caller must request the thread
// (after unlocking) with wl_request_thread.
static bool wl_bind_locked(struct workloop* wl)
{
	int n = 0, queued;
	bool deliver_request = wl->has_request && wl->request_active;

	// x86Sim: no servicer while a thread owns the workloop (XNU kqworkloop_wakeup)
	if (wl->servicing || wl->owner != 0 || (!deliver_request && wl->npending == 0))
		return false;

	if (deliver_request)
	{
		wl->request_active = false;
		struct kevent_qos_s* ev = &wl->batch.events[n++];
		*ev = wl->request;
		ev->flags &= ~(EV_ADD | EV_DELETE | EV_ERROR | EV_RECEIPT);
		ev->data = 0;
	}
	wl->batch.id = wl->id;
	wl->data = (struct wq_kevent_data) {
		.events = wl->batch.events,
		.workloop = 1,
		.capacity = WL_EVENTS + 1,
		.returned = wl_returned,
		.run = wq_batch_new_run(),
	};
	do
	{
		queued = wl->npending < WL_EVENTS ? wl->npending : WL_EVENTS;
		wl_take_locked(wl, &wl->batch.events[n], queued);
		n += wq_events_claim(&wl->batch.events[n], queued, &wl->data);
	}
	while (n == 0 && wl->npending > 0);
	if (n == 0)
	{
		wl->data.run = 0;
		return false; // (their knotes were all deleted)
	}
	wq_msgs_hand(wl->batch.events, n, &wl->data);
	wl->data.nevents = n;
	wl->servicing = true;
	WLTRACE("bind 0x%llx: %d events (request %d)\n", (unsigned long long) wl->id, n, deliver_request);
	return true;
}

static void wl_request_thread(struct workloop* wl)
{
	uint32_t prio = wl->has_request && wl->request.qos != 0 ? wl->request.qos : WQ_KEVENT_PRIORITY;
	sys_workq_kernreturn(WQOPS_QUEUE_REQTHREAD_FOR_KEVENT, &wl->data, 1, prio & ~PTHREAD_PRIORITY_EVENT_MANAGER_FLAG);
}

// Drop queued events for a knote that was deleted or disabled. x86Sim: an EV_UDATA_SPECIFIC knote is
// (ident, filter, udata), as in libkqueue: two dispatch sources on one target (two DISPATCH_SOURCE_TYPE_PROC
// sources on a child) are two knotes, and the first one's EV_ONESHOT delete or EV_DISPATCH disable dropped the
// other's queued event with it.
static void wl_purge_locked(struct workloop* wl, const struct kevent_qos_s* ch)
{
	int i, n = 0;
	for (i = 0; i < wl->npending; i++)
	{
		if (wl->pending[i].ident == ch->ident && wl->pending[i].filter == ch->filter
				&& (!(ch->flags & EV_UDATA_SPECIFIC) || wl->pending[i].udata == ch->udata))
		{
			wq_msg_drop(&wl->pending[i]);
			continue;
		}
		wl->pending[n++] = wl->pending[i];
	}
	wl->npending = n;
}

static void wl_post_event(uint64_t id, const struct kevent_qos_s* ev)
{
	struct workloop* wl;
	bool request = false;

	WLTRACE("event 0x%llx: ident=0x%llx filter=%d flags=0x%x fflags=0x%x data=0x%llx ext=%llx,%llx\n",
		(unsigned long long) id, (unsigned long long) ev->ident, ev->filter, ev->flags, ev->fflags,
		(unsigned long long) ev->data, (unsigned long long) ev->ext[0], (unsigned long long) ev->ext[1]);
	libsimple_lock_lock(&wl_lock);
	// x86Sim: a delete recorded before this is skipped here; one recorded after purges it
	if (!wq_knote_live(ev))
	{
		libsimple_lock_unlock(&wl_lock);
		wq_msg_drop(ev);
		wq_msgs_sweep();
		return;
	}
	wl = wl_get_locked(id);
	if (wl != NULL)
	{
		if (wl_room_locked(wl, 1))
			wl->pending[wl->npending++] = *ev;
		else
			wq_msg_drop(ev);
		request = wl_bind_locked(wl);
	}
	else
		wq_msg_drop(ev);
	libsimple_lock_unlock(&wl_lock);
	wq_msgs_sweep();

	if (request)
		wl_request_thread(wl);
}

// The servicing thread returned (WQOPS_THREAD_WORKLOOP_RETURN)
static void wl_returned(struct wq_kevent_data* data)
{
	struct workloop* wl = (struct workloop*) ((char*) data - offsetof(struct workloop, data));
	int n = data->nevents, nerr = 0;
	struct kevent_qos_s errors[WL_EVENTS + 1]; // (as many as a batch has events, the request's among them)
	bool request;

	WLTRACE("return 0x%llx: %d changes\n", (unsigned long long) wl->id, n);
	__atomic_store_n(&data->run, 0, __ATOMIC_RELEASE);
	wq_msgs_returned(data);
	// x86Sim: XNU applies the changes a servicer returns (KEVENT_FLAG_PARKING) and hands
	// their errors back to it, e.g. an ESTALE "leave" that libdispatch then redrives. They
	// were dropped, and the first error also stopped the remaining changes.
	if (n > 0)
		nerr = sys_kevent_id(wl->id, data->events, n < WL_EVENTS + 1 ? n : WL_EVENTS + 1, errors, WL_EVENTS + 1, NULL, NULL,
			KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_ERROR_EVENTS);
	if (nerr < 0)
		nerr = 0;
	{
		// (a knote that is gone already was to be deleted: nothing to say)
		int kept = 0;
		for (int i = 0; i < nerr; i++)
			if (!((errors[i].flags & EV_DELETE) && (errors[i].flags & EV_ERROR) && errors[i].data == ENOENT))
				errors[kept++] = errors[i];
		nerr = kept;
	}

	libsimple_lock_lock(&wl_lock);
	// the servicer is never the owner (XNU kqueue_threadreq_bind)
	if (wl->owner == wl_self())
		wl->owner = 0;
	if (nerr > 0 && wl_room_locked(wl, nerr))
	{
		memmove(&wl->pending[nerr], wl->pending, wl->npending * sizeof(struct kevent_qos_s));
		memmove(wl->pending, errors, nerr * sizeof(struct kevent_qos_s));
		wl->npending += nerr;
	}
	wl->servicing = false;
	request = wl_bind_locked(wl);
	libsimple_lock_unlock(&wl_lock);
	wq_msgs_sweep();

	if (request)
		wl_request_thread(wl);
}

// Debounce: the change only applies if (*addr & mask) == (value & mask)
// x86Sim: like filt_wlupdate, the loaded value goes back in ext[VALUE] (libdispatch redrives
// an ESTALE error from it), and ownership is discovered/ended here
static bool wl_stale(struct workloop* wl, struct kevent_qos_s* ch)
{
	const uint64_t* addr = (const uint64_t*) ch->ext[EV_EXTIDX_WL_ADDR];
	uint32_t new_owner = wl->owner;
	bool stale = false;

	if (addr != NULL)
	{
		uint64_t value = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
		stale = ((value ^ ch->ext[EV_EXTIDX_WL_VALUE]) & ch->ext[EV_EXTIDX_WL_MASK]) != 0;
		ch->ext[EV_EXTIDX_WL_VALUE] = value;
		if (!stale && (ch->fflags & NOTE_WL_DISCOVER_OWNER) && !(ch->fflags & NOTE_WL_INNER_OWNER) && wl_port_mask(value) != 0)
			new_owner = wl_port_mask(value);
	}
	if ((ch->fflags & NOTE_WL_END_OWNERSHIP) && new_owner == wl_self())
		new_owner = 0;
	if (new_owner != wl->owner)
		WLTRACE("  owner 0x%llx: 0x%x -> 0x%x\n", (unsigned long long) wl->id, wl->owner, new_owner);
	wl->owner = new_owner;
	return stale;
}

// Apply one EVFILT_WORKLOOP change; returns 0 or a (positive) errno
static int wl_change(uint64_t id, struct kevent_qos_s* ch)
{
	uint32_t cmd = ch->fflags & NOTE_WL_COMMANDS_MASK;
	struct workloop* wl;
	struct wl_waiter* waiter = NULL;
	bool request = false;
	int err = 0, i;

	libsimple_lock_lock(&wl_lock);
	wl = wl_get_locked(id);
	if (wl == NULL)
		err = ENOMEM;
	else if (wl_stale(wl, ch))
	{
		err = (ch->fflags & NOTE_WL_IGNORE_ESTALE) ? 0 : ESTALE;
		// ending ownership may let a pending thread request run
		request = wl_bind_locked(wl);
	}
	else if (cmd == NOTE_WL_SYNC_WAKE && (ch->fflags & NOTE_WL_INNER_OWNER))
	{
		// Not a wake. It was taken for one: the thread's own wait for the workloop, made next, came back at once while
		// another thread still owned it. Both ran, both unlocked, and the queue stood still for good, or libdispatch
		// stopped the process (logd did, and with it everything that logs. tools/calls/workloop-sync.c in juicebox)
	}
	else if (cmd == NOTE_WL_THREAD_REQUEST)
	{
		if (ch->flags & (EV_DELETE | EV_DISABLE))
		{
			wl->has_request = false;
			wl->request_active = false;
			request = wl_bind_locked(wl);
		}
		else if ((ch->flags & EV_ADD) || wl->has_request)
		{
			uint32_t qos = wl->request.qos;
			wl->request = *ch;
			if (wl->has_request && !(ch->fflags & NOTE_WL_UPDATE_QOS) && !(ch->flags & EV_ADD))
				wl->request.qos = qos;
			wl->has_request = true;
			wl->request_active = true;
			request = wl_bind_locked(wl);
		}
		else
			err = ENOENT;
	}
	else if (cmd == NOTE_WL_SYNC_WAIT || cmd == NOTE_WL_SYNC_WAKE)
	{
		struct wl_waiter* w = NULL;
		for (i = 0; i < wl_waiters_top; i++)
		{
			if (wl_waiters[i].used && !wl_waiters[i].deleted && wl_waiters[i].workloop == id && wl_waiters[i].ident == ch->ident)
			{
				w = &wl_waiters[i];
				break;
			}
		}
		if (w == NULL && (ch->flags & EV_ADD) && !(ch->flags & EV_DELETE))
		{
			for (i = 0; i < WL_WAITERS && wl_waiters[i].used; i++);
			if (i < WL_WAITERS)
			{
				w = &wl_waiters[i];
				if (i >= wl_waiters_top)
					wl_waiters_top = i + 1;
				*w = (struct wl_waiter) { .workloop = id, .ident = ch->ident, .used = true };
			}
			else
				WLLOG("workloop: too many sync waiters\n");
		}

		if (w == NULL)
			err = (ch->flags & EV_ADD) ? ENOMEM : ENOENT;
		else if (ch->flags & EV_DELETE)
		{
			// a blocked waiter is released and frees the entry itself
			if (!w->woken)
			{
				w->woken = true;
				sem_up(&w->sem);
			}
			if (w->blocked)
				w->deleted = true;
			else
				w->used = false;
		}
		else if (cmd == NOTE_WL_SYNC_WAKE)
		{
			if (!w->woken)
			{
				w->woken = true;
				sem_up(&w->sem);
			}
		}
		else if (!w->woken)
		{
			waiter = w;
			w->blocked = true;
		}
		if (err == 0)
			request = wl_bind_locked(wl);
	}
	else if (cmd != 0)
	{
		WLLOG("workloop 0x%llx: unhandled fflags 0x%x flags 0x%x\n", (unsigned long long) id, ch->fflags, ch->flags);
		err = ENOTSUP;
	}
	libsimple_lock_unlock(&wl_lock);

	if (request)
		wl_request_thread(wl);
	if (waiter != NULL)
	{
		WLTRACE("  sync wait 0x%llx\n", (unsigned long long) ch->ident);
		while (!__atomic_load_n(&waiter->woken, __ATOMIC_ACQUIRE))
			sem_down(&waiter->sem, -1);
		libsimple_lock_lock(&wl_lock);
		waiter->blocked = false;
		if (waiter->deleted)
			waiter->used = false;
		libsimple_lock_unlock(&wl_lock);
	}
	return err;
}

long sys_kevent_id(unsigned long long id, const struct kevent_qos_s *changelist, int nchanges,
			struct kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	int i, nout = 0;

	if (!darling_foreign_libsystem())
		return -ENOSYS;
	libsimple_once(&wq_manager_once, wq_start_manager, NULL);
	WLTRACE("kevent_id 0x%llx: nchanges=%d nevents=%d flags=0x%x\n", id, nchanges, nevents, flags);

	for (i = 0; i < nchanges; i++)
	{
		struct kevent_qos_s chcopy = changelist[i];
		struct kevent_qos_s* ch = &chcopy;
		int err;

		WLTRACE("  ident=0x%llx filter=%d flags=0x%x fflags=0x%x qos=0x%x ext=%llx,%llx,%llx,%llx\n",
			(unsigned long long) ch->ident, ch->filter, ch->flags, ch->fflags, ch->qos,
			(unsigned long long) ch->ext[0], (unsigned long long) ch->ext[1],
			(unsigned long long) ch->ext[2], (unsigned long long) ch->ext[3]);

		if (is_sync_ipc(ch))
			err = 0;
		else if (ch->filter == EVFILT_WORKLOOP)
		{
			err = wl_change(id, ch);
			wq_msgs_sweep();
		}
		else
		{
			struct kevent64_s rc;
			int nr = wq_apply_changes(ch, 1, &rc, id);
			err = nr < 0 ? -nr : ((nr > 0 && (rc.flags & EV_ERROR)) ? rc.data : 0);
			// (a deferred delete's event is with a thread already: see wq_events_claim)
			if ((ch->flags & (EV_DELETE | EV_DISABLE)) && err != EINPROGRESS)
			{
				libsimple_lock_lock(&wl_lock);
				struct workloop* wl = wl_get_locked(id);
				if (wl != NULL)
					wl_purge_locked(wl, ch);
				libsimple_lock_unlock(&wl_lock);
				wq_msgs_sweep();
			}
		}

		if (err == 0)
			continue;
		WLTRACE("  -> error %d\n", err);
		if (eventlist == NULL || nout >= nevents)
			return -err;
		eventlist[nout] = *ch;
		eventlist[nout].flags = ch->flags | EV_ERROR; // x86Sim: XNU keeps the flags
		eventlist[nout].data = err;
		nout++;
	}

	if (flags & KEVENT_FLAG_ERROR_EVENTS)
		return nout;

	// The servicer (or a thread about to park) picks up events queued meanwhile
	if (eventlist != NULL && nevents > nout)
	{
		libsimple_lock_lock(&wl_lock);
		struct workloop* wl = wl_get_locked(id);
		if (wl != NULL && wl->npending > 0)
		{
			int n = wl->npending < nevents - nout ? wl->npending : nevents - nout;
			wl_take_locked(wl, &eventlist[nout], n);
			n = wq_events_claim(&eventlist[nout], n, wl->data.run != 0 ? &wl->data : NULL);
			wq_msgs_hand(&eventlist[nout], n, &wl->data); // (its servicer's until it returns its batch)
			nout += n;
		}
		libsimple_lock_unlock(&wl_lock);
		wq_msgs_sweep();
	}
	return nout;
}
#else
long sys_kevent_id(unsigned long long id, const struct kevent_qos_s *changelist, int nchanges,
			struct kevent_qos_s *eventlist, int nevents,
			void* data_out, unsigned long* data_available, unsigned int flags)
{
	return -ENOSYS;
}
#endif
