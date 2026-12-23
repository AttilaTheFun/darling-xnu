#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.h>

#include <sys/errno.h>
#include <stdint.h>
#include <pthread/tsd_private.h>
#include <darling/emulation/common/tsd.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/tsd.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>

#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/qos_nice.h>

#include <darlingserver/rpc.h>

// pthread_create's flags (libpthread's internal.h)
#define PTHREAD_START_QOSCLASS      0x08000000
#define PTHREAD_START_QOSCLASS_MASK 0x00ffffff

int pthread_obj_size;
bsdthread_entry_t pthread_entry_point;
bsdwqthread_entry_t wqueue_entry_point;

#define PTHREAD_FEATURE_DISPATCHFUNC 1
#define PTHREAD_FEATURE_QOS_MAINTENANCE 0x10
#define PTHREAD_FEATURE_QOS_DEFAULT 0x40000000
#define WORKQ_FEATURE_FINEPRIO 0x02
#define WORKQ_FEATURE_KEVENT 0x40
#define WORKQ_FEATURE_WORKLOOP 0x80
#define PTHREAD_FEATURE_BSDTHREADCTL 0x04
#define PTHREAD_FEATURE_SETSELF 0x08

struct _pthread_registration_data {
	uint64_t version;

	uint64_t dispatch_queue_offset;
	uint64_t main_qos;
	uint32_t tsd_offset;
	uint32_t return_to_kernel_offset;
	uint32_t mach_thread_self_offset;
} __attribute__ ((packed));

static struct _pthread_registration_data g_pth_regdata;
static bool g_registered = false;

bool bsdthread_registered(void)
{
	return g_registered;
}

uintptr_t* bsdthread_cancel_marked_slot(void)
{
	return (uintptr_t*) _os_tsd_get_base() + __PTK_DARLING_CANCEL_MARKED;
}

void set_thread_handles(uintptr_t pthread_handle)
{
	uintptr_t tsd = pthread_handle + g_pth_regdata.tsd_offset;
	uintptr_t dispatch_qaddr = tsd + g_pth_regdata.dispatch_queue_offset;
	// (the thread's own: set_thread_handles runs on it, with the TSD the emulation keeps its slots in)
	uintptr_t* cancel_marked = bsdthread_cancel_marked_slot();

	*cancel_marked = 0;
	if (dserver_rpc_set_thread_handles(pthread_handle, dispatch_qaddr, (uintptr_t) cancel_marked) < 0) {
		__simple_abort();
	}
}

// (juicebox: thread names) applehost's: a thread's handles as its program's libpthread has them (patch-crash.py)
__attribute__((visibility("default")))
void __darling_set_thread_handles(uintptr_t pthread_handle)
{
	set_thread_handles(pthread_handle);
}

#ifndef VARIANT_DYLD
extern bool darling_foreign_libsystem(void);
#endif

long sys_bsdthread_register(void* thread_start, void* wqthread, int pthsize,
		const struct _pthread_registration_data* pth_regdata,
		unsigned long pth_regdata_len, unsigned long long dpq_offset)
{
	pthread_obj_size = pthsize;
	pthread_entry_point = (bsdthread_entry_t) thread_start;
	wqueue_entry_point = (bsdwqthread_entry_t) wqthread;
	g_pth_regdata = *pth_regdata;

	// x86Sim: as XNU's bsdthread_register: the kernel copies the main thread's QoS out into the registration data
	// (the thread's requested QoS, THREAD_QOS_LEGACY = QOS_CLASS_DEFAULT when none was requested), and libpthread
	// keeps it as qos_class_main(). Darling left it 0 (QOS_CLASS_UNSPECIFIED), so +[BSServiceQuality main]
	// (BoardServices) hit its "invalid QoS class" assertion: mobiletimerd (AlarmKit) trapped at every start and apps'
	// AlarmManager.requestAuthorization() never answered. Encoding: _pthread_priority_make_from_thread_qos(4, 0, 0).
	if (pth_regdata_len >= __builtin_offsetof(struct _pthread_registration_data, main_qos) + sizeof(uint64_t)) {
		const uint64_t legacy_qos_pp = (1ull << (8 + 4 - 1)) | 0xff;
		((struct _pthread_registration_data*)pth_regdata)->main_qos = legacy_qos_pp;
		g_pth_regdata.main_qos = legacy_qos_pp;
	}

	set_thread_handles(_pthread_getspecific_direct(_PTHREAD_TSD_SLOT_PTHREAD_SELF));

	qos_nice_register();

	// libpthread has set up the TSD of this thread, and it does so for every thread it creates later
	g_registered = true;

#ifndef VARIANT_DYLD
	// The iOS simulator's libdispatch requires QoS maintenance and kevent workqueues;
	// those processes get the XNU-style asynchronous kevent workq (see kevent_qos.c).
	// libpthread insists on BSDTHREADCTL and SETSELF whenever any feature is reported.
	if (darling_foreign_libsystem())
		return WORKQ_FEATURE_KEVENT | WORKQ_FEATURE_WORKLOOP | WORKQ_FEATURE_FINEPRIO | PTHREAD_FEATURE_QOS_MAINTENANCE
			| PTHREAD_FEATURE_DISPATCHFUNC | PTHREAD_FEATURE_QOS_DEFAULT
			| PTHREAD_FEATURE_BSDTHREADCTL | PTHREAD_FEATURE_SETSELF;
#endif
	return /* WORKQ_FEATURE_KEVENT | WORKQ_FEATURE_FINEPRIO | PTHREAD_FEATURE_QOS_MAINTENANCE 
		| PTHREAD_FEATURE_DISPATCHFUNC | PTHREAD_FEATURE_QOS_DEFAULT */ 0;
}

// Before you make any changes to the assembly code, I strongly recommend looking at the `_thread_start`
// code. `_thread_start` does not follow the usual calling conventions you would expect. You can find the
// source in `libpthread/src/pthread_asm.S`.
void (*__darling_thread_adopt_hook)(void* self, int workqueue) = 0;

void pthread_entry_point_wrapper(void* self, int thread_port, void* funptr,
		void* funarg, unsigned long stack_addr, unsigned int flags)
{
	if (__darling_thread_adopt_hook)
		__darling_thread_adopt_hook(self, 0);
	sigexc_thread_setup();

	set_thread_handles((uintptr_t) self);
	// (always, as a new Linux thread has its creator's nice value)
	qos_nice_priority((flags & PTHREAD_START_QOSCLASS) ? (flags & PTHREAD_START_QOSCLASS_MASK) : 0);

	// No additional function calls should occur beyond this point. Otherwise, we will risk our
	// registers being call-clobbered. I recommend reading the following doc for more details:
	// https://gcc.gnu.org/onlinedocs/gcc/Local-Register-Variables.html
#if __x86_64__
	register void*         arg1 asm("rdi") = self;
	register int           arg2 asm("esi") = thread_port;
	register void*         arg3 asm("rdx") = funptr;
	register void*         arg4 asm("rcx") = funarg;
	register unsigned long arg5 asm("r8")  = stack_addr;
	register unsigned int  arg6 asm("r9d") = flags;
#elif __i386__
	register void*         arg1 asm("eax") = self;
	register int           arg2 asm("ebx") = thread_port;
	register void*         arg3 asm("ecx") = funptr;
	register void*         arg4 asm("edx") = funarg;
	register unsigned long arg5 asm("edi") = stack_addr;
	register unsigned int  arg6 asm("esi") = flags;
#elif defined(__aarch64__) || defined(__arm64__)
	register void*         arg1 asm("x0") = self;
	register int           arg2 asm("w1") = thread_port;
	register void*         arg3 asm("x2") = funptr;
	register void*         arg4 asm("x3") = funarg;
	register unsigned long arg5 asm("x4") = stack_addr;
	register unsigned int  arg6 asm("w5") = flags;
#endif

#if __x86_64__
	__asm__ __volatile__ (
		// `_thread_start` does not expect the stack to be aligned (using the
		// call instruction will add the return address to the stack, causing
		// it to be aligned).
		"jmpq *%[pthread_entry_point]\n"
		::
		// Arguments follow the usual x86_64 calling conventions.
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[pthread_entry_point] "r"(pthread_entry_point)
	);
#elif __i386__
	__asm__ __volatile__ (
		// `_thread_start` does not expect the stack to be aligned.
		"jmpl *%[pthread_entry_point]\n"
		::
		// `_thread_start` does not follow the i386 calling conventions
		// for arguments. Instead of storing the arguments into the stack,
		// the arguments are stored in the registers.
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[pthread_entry_point] "rmi"(pthread_entry_point)
	);
#elif defined(__aarch64__) || defined(__arm64__)
	__asm__ __volatile__ (
		"br %[pthread_entry_point]\n"
		::
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[pthread_entry_point] "r"(pthread_entry_point)
	);
#else
	#error "Missing assembly for architecture"
	// pthread_entry_point(self, thread_port, funptr, funarg, stack_addr, flags);
#endif

	// `_thread_start` actually does actually return, but since we are jumping to 
	// (instead of calling) `_thread_start`, `_thread_start` will return to the 
	// method that called this method.
	__builtin_unreachable();
}

// a workqueue thread's QoS for this run, from its flags (WQ_FLAG_THREAD_*)
static void wqueue_set_qos(int flags)
{
	if (flags & 0x00100000 /* WQ_FLAG_THREAD_EVENT_MANAGER */)
		qos_nice_thread(QOS_NICE_MANAGER);
	else
		qos_nice_thread((flags & 0x00004000 /* WQ_FLAG_THREAD_PRIO_QOS */) ? (flags & 0xfff) : QOS_NICE_UNSPECIFIED);
}

void wqueue_entry_point_wrapper(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents)
{
	uintptr_t sp;

	if (__darling_thread_adopt_hook)
		__darling_thread_adopt_hook(self, 1);
	sigexc_thread_setup();
	// x86Sim: remember where this thread entered _start_wqthread, so a reused thread can
	// re-enter on the same (empty) stack, see wqueue_entry_point_asm_jump_entry_stack
#if defined(__x86_64__)
	__asm__ __volatile__ ("movq %%rsp, %0" : "=r"(sp));
#elif defined(__aarch64__)
	__asm__ __volatile__ ("mov %0, sp" : "=r"(sp));
#endif
	_pthread_setspecific_direct(__PTK_DARLING_WQ_ENTRY_SP, sp);
	_pthread_setspecific_direct(__PTK_DARLING_WQ_FLAGS, reuse); // x86Sim: see wq_mgr_* in workq_kernreturn.c
	wqueue_set_qos(reuse);
	wqueue_entry_point_asm_jump(self, thread_port, stackaddr, item, reuse, nevents);
}

// x86Sim: re-enter _start_wqthread for a reused workqueue thread with rsp reset to where the
// thread first entered it, as XNU's kernel starts each workqueue invocation on a fresh stack.
// Jumping from deep inside the WQOPS_THREAD_RETURN call chain leaked that chain on every
// reuse until a busy daemon's stack overflowed (notifyd after ~450 reuses).
void wqueue_entry_point_asm_jump_entry_stack(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents) {
	uintptr_t entry_sp = _pthread_getspecific_direct(__PTK_DARLING_WQ_ENTRY_SP);
	_pthread_setspecific_direct(__PTK_DARLING_WQ_FLAGS, reuse); // x86Sim: see wq_mgr_* in workq_kernreturn.c
	wqueue_set_qos(reuse);
	if (entry_sp == 0)
		wqueue_entry_point_asm_jump(self, thread_port, stackaddr, item, reuse, nevents);

#if defined(__x86_64__)
	register void* arg1 asm("rdi") = self;
	register int   arg2 asm("esi") = thread_port;
	register void* arg3 asm("rdx") = stackaddr;
	register void* arg4 asm("rcx") = item;
	register int   arg5 asm("r8d") = reuse;
	register int   arg6 asm("r9d") = nevents;
	register uintptr_t sp asm("r10") = entry_sp;
	register void* entry asm("r11") = wqueue_entry_point;

	__asm__ __volatile__ (
		"movq %[sp], %%rsp\n"
		"jmpq *%[entry]\n"
		::
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[sp] "r"(sp), [entry] "r"(entry)
	);
#elif defined(__aarch64__)
	register void* arg1 asm("x0") = self;
	register long  arg2 asm("x1") = thread_port;
	register void* arg3 asm("x2") = stackaddr;
	register void* arg4 asm("x3") = item;
	register long  arg5 asm("x4") = reuse;
	register long  arg6 asm("x5") = nevents;
	register uintptr_t sp asm("x9") = entry_sp;
	register void* entry asm("x10") = wqueue_entry_point;

	__asm__ __volatile__ (
		"mov sp, %[sp]\n"
		"br %[entry]\n"
		::
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[sp] "r"(sp), [entry] "r"(entry)
	);
#endif
	__builtin_unreachable();
}

// Before you make any changes to the assembly code, I strongly recommend looking at the `_start_wqthread`
// code. `_start_wqthread` does not follow the usual calling conventions you would expect. You can find the
// source in `libpthread/src/pthread_asm.S`.
void wqueue_entry_point_asm_jump(void* self, int thread_port, void* stackaddr,
		void* item, int reuse, int nevents) {
	
	// No additional function calls should occur beyond this point. Otherwise, we will risk our
	// registers being call-clobbered. I recommend reading the following doc for more details:
	// https://gcc.gnu.org/onlinedocs/gcc/Local-Register-Variables.html
#if __x86_64__
	register void* arg1 asm("rdi") = self;
	register int   arg2 asm("esi") = thread_port;
	register void* arg3 asm("rdx") = stackaddr;
	register void* arg4 asm("rcx") = item;
	register int   arg5 asm("r8d") = reuse;
	register int   arg6 asm("r9d") = nevents;
#elif __i386__
	register void* arg1 asm("eax") = self;
	register int   arg2 asm("ebx") = thread_port;
	register void* arg3 asm("ecx") = stackaddr;
	register void* arg4 asm("edx") = item;
	register int   arg5 asm("edi") = reuse;
	register int   arg6 asm("esi") = nevents;
#elif defined(__aarch64__) || defined(__arm64__)
	register void* arg1 asm("x0") = self;
	register int   arg2 asm("w1") = thread_port;
	register void* arg3 asm("x2") = stackaddr;
	register void* arg4 asm("x3") = item;
	register int   arg5 asm("w4") = reuse;
	register int   arg6 asm("w5") = nevents;
#endif

#if __x86_64__
	__asm__ __volatile__ (
		// `_start_wqthread` does not expect the stack to be aligned (using the
		// call instruction will add the return address to the stack, causing
		// it to be aligned).
		// The kernel enters a workqueue thread on an empty stack, including when reusing one.
		// self sits right above the usable stack. Without this, every reuse of a thread
		// keeps the frames of the syscall that parked it, until the stack overflows.
		"movq %%rdi, %%rsp\n"
		"xorq %%rbp, %%rbp\n"
		"jmpq *%[wqueue_entry_point]\n"
		::
		// Arguments follow the usual x86_64 calling conventions.
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[wqueue_entry_point] "r"(wqueue_entry_point)
	);
#elif __i386__
	__asm__ __volatile__ (
		// As on x86_64, the kernel enters a workqueue thread on an empty stack whose top
		// is self, which is 16-byte aligned. `_start_wqthread` relies on that alignment
		// to keep every frame below it aligned. The frame of this function is not
		// aligned when it is called from `workq_kernreturn` on a reused thread, and SSE
		// spills to the stack then fault with SIGSEGV. Staying on this stack would also
		// leak the frames of the syscall that parked the thread.
		// All general purpose registers but ebp carry arguments, and the entry point may
		// be addressed relative to esp or ebp, so it is copied to the top of the new
		// stack while the old one is still current, and entered with ret.
		"pushl %[wqueue_entry_point]\n"
		"popl -4(%[self])\n"
		"leal -4(%[self]), %%esp\n"
		"xorl %%ebp, %%ebp\n"
		"ret\n"
		::
		// `_start_wqthread` does not follow the i386 calling conventions
		// for arguments. Instead of storing the arguments into the stack,
		// the arguments are stored in the registers.
		[self] "r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[wqueue_entry_point] "rmi"(wqueue_entry_point)
	);
#elif defined(__aarch64__) || defined(__arm64__)
	__asm__ __volatile__ (
		// Workqueue threads are allocated with `self` immediately above
		// the stack. Re-entry must discard the previous workqueue frames;
		// stackaddr (x2) is the bottom, not the top, of that stack.
		// Save the target before clearing FP/LR in case the compiler used
		// either register for the input operand.
		"mov x16, %[wqueue_entry_point]\n"
		"mov x29, xzr\n"
		"mov x30, xzr\n"
		"mov sp, %[stack_top]\n"
		"br x16\n"
		::
		"r"(arg1),"r"(arg2),"r"(arg3),"r"(arg4),"r"(arg5),"r"(arg6),
		[stack_top] "r"(arg1),
		[wqueue_entry_point] "r"(wqueue_entry_point)
		: "memory", "x16"
	);
#else
	#error "Missing assembly for architecture"
	// wqueue_entry_point(self, thread_port, stackaddr, item, reuse, nevents);
#endif

	// _start_wqthread never returns
	__builtin_unreachable();
}

