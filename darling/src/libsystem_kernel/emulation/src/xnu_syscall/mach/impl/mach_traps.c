#define ioctl __real_ioctl
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <mach/mach_traps.h>
#include <mach/thread_switch.h>
#include <mach/vm_statistics.h>
#include <mach/kern_return.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <mach/mach_init.h>
#include <mach/vm_page_size.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/mach/impl/mach_traps.h>
#include <darling/emulation/linux_premigration/ext/mremap.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/xnu_syscall/mach/impl/mach_sq.h>
#include <darling/emulation/conversion/mman/duct_mman.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockuser.h>

#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>

#define UNIMPLEMENTED_TRAP() { char msg[] = "Called unimplemented Mach trap: "; write(2, msg, sizeof(msg)-1); write(2, __FUNCTION__, sizeof(__FUNCTION__)-1); write(2, "\n", 1); x86sim_unsupported(__FUNCTION__, 0); }

mach_port_name_t mach_reply_port_impl(void)
{
	unsigned int port_name;
	if (dserver_rpc_mach_reply_port(&port_name) != 0) {
		port_name = MACH_PORT_NULL;
	}
	return port_name;
}

mach_port_name_t thread_self_trap_impl(void)
{
	unsigned int port_name;
	if (dserver_rpc_thread_self_trap(&port_name) != 0) {
		port_name = MACH_PORT_NULL;
	}
	return port_name;
}

mach_port_name_t host_self_trap_impl(void)
{
	unsigned int port_name;
	if (dserver_rpc_host_self_trap(&port_name) != 0) {
		port_name = MACH_PORT_NULL;
	}
	return port_name;
}

mach_msg_return_t mach_msg_trap_impl(
				mach_msg_header_t *msg,
				mach_msg_option_t option,
				mach_msg_size_t send_size,
				mach_msg_size_t rcv_size,
				mach_port_name_t rcv_name,
				mach_msg_timeout_t timeout,
				mach_port_name_t notify)
{
	return mach_msg_overwrite_trap_impl(msg,
			option, send_size, rcv_size,
			rcv_name, timeout, notify,
			msg, 0);
}

mach_msg_return_t mach_msg_overwrite_trap_impl(
				mach_msg_header_t *msg,
				mach_msg_option_t option,
				mach_msg_size_t send_size,
				mach_msg_size_t rcv_size,
				mach_port_name_t rcv_name,
				mach_msg_timeout_t timeout,
				mach_port_name_t notify,
				mach_msg_header_t *rcv_msg,
				mach_msg_size_t rcv_limit)
{
	int code;
	mach_msg_option_t restarted = 0;
	mach_msg_return_t result;

	// simple messages to this task's own ports in shared-queue mode
	if (mach_sq_msg(msg, option, send_size, rcv_size, rcv_name, timeout, rcv_msg, &result))
		return result;

retry:
	code = dserver_rpc_mach_msg_overwrite(msg, option | restarted, send_size, rcv_size, rcv_name, timeout, notify, rcv_msg);

	if (code < 0) {
		if (code == -DSERVER_RPC_RESTART) {
			// the server could not perform the call because a signal arrived while it needed this thread
			// (e.g. to map memory for a kernel object, or the memory in a message). the signal has been handled by now,
			// so make the call again, and say that it is the same one: the server may hold its message.
			// the caller never sees this, whatever its options.
			restarted = DSERVER_MACH_MSG_RESTARTED;
			goto retry;
		}
		if (code == -LINUX_EINTR) {
			// when the RPC call returns EINTR, it means we didn't manage to send the RPC message to the server;
			// when the RPC receive operation receives EINTR, it retries the call, meaning we should never see EINTR from an RPC receive.
			// therefore, if we wanted to both send and receive a message, this means the send (which is performed first) was interrupted.
			//
			// we also need to check if the caller wants to know about interrupts. if they want send interrupts, we tell them.
			// if they want receive interrupts, we tell them. otherwise, we retry the call.
			if ((option & MACH_SEND_MSG) != 0 && (option & MACH_SEND_INTERRUPT) != 0) {
				return MACH_SEND_INTERRUPTED;
			} else if ((option & MACH_RCV_MSG) != 0 && (option & MACH_RCV_INTERRUPT) != 0) {
				return MACH_RCV_INTERRUPTED;
			} else {
				goto retry;
			}
		}
		__simple_printf("mach_msg_overwrite failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t semaphore_signal_trap_impl(
				mach_port_name_t signal_name)
{
	int code = dserver_rpc_semaphore_signal(signal_name);

	// x86Sim: experiment — retry transient send failures to darlingserver
	for (int i = 0; i < 50 && (code == -111 /* ECONNREFUSED */ || code == -11 /* EAGAIN */); i++) {
		struct timespec ts = { 0, 2000000 };
		LINUX_SYSCALL(__NR_nanosleep, &ts, NULL);
		code = dserver_rpc_semaphore_signal(signal_name);
	}

	if (code < 0) {
		__simple_printf("semaphore_signal failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}
					      
kern_return_t semaphore_signal_all_trap_impl(
				mach_port_name_t signal_name)
{
	int code = dserver_rpc_semaphore_signal_all(signal_name);

	if (code < 0) {
		__simple_printf("semaphore_signal_all failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t semaphore_signal_thread_trap_impl(
				mach_port_name_t signal_name,
				mach_port_name_t thread_name)
{
	UNIMPLEMENTED_TRAP();
	return KERN_FAILURE;
}

kern_return_t semaphore_wait_trap_impl(
				mach_port_name_t wait_name)
{
	int code = dserver_rpc_semaphore_wait(wait_name);

	if (code < 0) {
		if (code == -LINUX_EINTR) {
			return KERN_ABORTED;
		}
		__simple_printf("semaphore_wait failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t semaphore_wait_signal_trap_impl(
				mach_port_name_t wait_name,
				mach_port_name_t signal_name)
{
	int code = dserver_rpc_semaphore_wait_signal(wait_name, signal_name);

	if (code < 0) {
		if (code == -LINUX_EINTR) {
			return KERN_ABORTED;
		}
		__simple_printf("semaphore_wait_signal failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t semaphore_timedwait_trap_impl(
				mach_port_name_t wait_name,
				unsigned int sec,
				clock_res_t nsec)
{
	int code = dserver_rpc_semaphore_timedwait(wait_name, sec, nsec);

	if (code < 0) {
		if (code == -LINUX_EINTR) {
			return KERN_ABORTED;
		}
		__simple_printf("semaphore_timedwait failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t semaphore_timedwait_signal_trap_impl(
				mach_port_name_t wait_name,
				mach_port_name_t signal_name,
				unsigned int sec,
				clock_res_t nsec)
{
	int code = dserver_rpc_semaphore_timedwait_signal(wait_name, signal_name, sec, nsec);

	if (code < 0) {
		if (code == -LINUX_EINTR) {
			return KERN_ABORTED;
		}
		__simple_printf("semaphore_timedwait_signal failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t clock_sleep_trap_impl(
				mach_port_name_t clock_name,
				sleep_type_t sleep_type,
				int sleep_sec,
				int sleep_nsec,
				mach_timespec_t	*wakeup_time)
{
	UNIMPLEMENTED_TRAP();
	return KERN_FAILURE;
}

kern_return_t _kernelrpc_mach_vm_allocate_trap_impl(
				mach_port_name_t target,
				mach_vm_offset_t *addr,
				mach_vm_size_t size,
				int flags)
{
	if (target != 0 && target != mach_task_self())
	{
		int code = dserver_rpc_mach_vm_allocate(target, addr, size, flags);

		if (code < 0) {
			__simple_printf("mach_vm_allocate failed (internally): %d\n", code);
			__simple_abort();
		}

		return code;
	}
	else
	{
		return _kernelrpc_mach_vm_map_trap_impl(target, addr,
				size, 0, flags, VM_PROT_READ | VM_PROT_WRITE);
	}
}

// x86Sim: mach_vm_map(copy=TRUE) of a memory entry into this task (libsyscall mach_vm.c), done here instead of by
// darlingserver. The MIG routine had darlingserver allocate the pages in this process with an S2C mmap (a round trip
// to this thread) and write the snapshot into them with process_vm_writev, taking every page fault remotely: ~26 us
// of darlingserver per call, and libxpc maps each out-of-line xpc_data (> 16 KB) this way (~1800/s, ~30 per frame on
// an idle visionOS device). Now darlingserver hands over the entry's memfd and the range (x86sim_entry_copy_fd), and
// this allocates private memory as the vm_map trap does and preads the same bytes into it: the same private snapshot
// of the entry's current contents, the same protection (cur_protection plus write, as darlingserver gave it) and
// placement flags. Anything else returns MACH_SEND_INVALID_DEST and the caller uses the MIG routine: another task,
// unusual flags, frozen snapshots (>= 256 KB, darlingserver shares those pages), and a darlingserver too old to know
// the call (probed once per process with x86sim_memfd_for_region(0, 0): a call number the server doesn't know is
// dropped and its caller would wait for ever).
static int x86sim_entry_copy_supported = -1;

kern_return_t __darling_x86sim_vm_map_copy(
				mach_port_name_t target,
				mach_vm_address_t *address,
				mach_vm_size_t size,
				mach_vm_offset_t mask,
				int flags,
				mach_port_name_t object,
				memory_object_offset_t offset,
				vm_prot_t cur_protection)
{
	if (target != mach_task_self() || size == 0)
		return MACH_SEND_INVALID_DEST;
	if ((flags & ~(VM_FLAGS_ANYWHERE | VM_FLAGS_OVERWRITE | VM_FLAGS_RETURN_DATA_ADDR | VM_FLAGS_ALIAS_MASK)) != 0
		|| (flags >> 24) == VM_MEMORY_REALLOC)
		return MACH_SEND_INVALID_DEST;

	if (x86sim_entry_copy_supported < 0)
	{
		int probe_fd = -1;
		uint64_t caps = 0;
		uint32_t shared = 0;
		int code = dserver_rpc_x86sim_memfd_for_region(0, 0, &probe_fd, &caps, &shared);
		if (probe_fd >= 0)
			LINUX_SYSCALL1(__NR_close, probe_fd);
		x86sim_entry_copy_supported = (code == 0 && (caps & 1)) ? 1 : 0;
	}
	if (!x86sim_entry_copy_supported)
		return MACH_SEND_INVALID_DEST;

	int fd = -1;
	uint64_t file_offset = 0, map_size = 0, data_adjust = 0;
	if (dserver_rpc_x86sim_entry_copy_fd(object, offset, size, flags, &fd, &file_offset, &map_size, &data_adjust) != 0 || fd < 0)
		return MACH_SEND_INVALID_DEST;

	mach_vm_address_t addr = *address;
	kern_return_t kr = KERN_SUCCESS;
	if ((flags & VM_FLAGS_ANYWHERE) && mask == 0)
	{
		// the usual case: as the vm_map trap's mmap, but MAP_POPULATE: the pages are allocated in one go, not by a
		// fault per page during the pread (64 KB: 6.5 instead of 9.5 us natively)
		long r = LINUX_SYSCALL6(__NR_mmap, addr, map_size, (cur_protection | VM_PROT_WRITE) & 7,
			LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | 0x8000 /* LINUX_MAP_POPULATE */, -1, 0);
		if ((unsigned long)r > (unsigned long)-4096)
			kr = KERN_NO_SPACE;
		else
			addr = r;
	}
	else
		kr = _kernelrpc_mach_vm_map_trap_impl(target, &addr, map_size, mask,
			flags & (VM_FLAGS_ANYWHERE | VM_FLAGS_OVERWRITE), cur_protection | VM_PROT_WRITE);
	if (kr != KERN_SUCCESS)
	{
		LINUX_SYSCALL1(__NR_close, fd);
		return kr;
	}

	uint64_t done = 0;
	while (done < map_size)
	{
		long n = LINUX_SYSCALL(__NR_pread64, fd, (void*)(addr + done), map_size - done, file_offset + done);
		if (n == -LINUX_EINTR)
			continue;
		if (n <= 0)
			break;
		done += n;
	}
	LINUX_SYSCALL1(__NR_close, fd);
	if (done < map_size)
	{
		// the entry is always as large as the range (darlingserver checked): failing here is unexpected
		LINUX_SYSCALL2(__NR_munmap, addr, map_size);
		return MACH_SEND_INVALID_DEST;
	}

	*address = addr + data_adjust;
	return KERN_SUCCESS;
}

kern_return_t _kernelrpc_mach_vm_deallocate_trap_impl(
				mach_port_name_t target,
				mach_vm_address_t address,
				mach_vm_size_t size
)
{
	int ret;

	if (target != 0 && target != mach_task_self())
	{
		int code = dserver_rpc_mach_vm_deallocate(target, address, size);

		if (code < 0) {
			__simple_printf("mach_vm_deallocate failed (internally): %d\n", code);
			__simple_abort();
		}

		return code;
	}
	else
	{
		// XNU returns KERN_INVALID_ARGUMENT for address overflow, 
		// and allows NULL address if size is 0.
		if (address + size < address)
		{
			return KERN_INVALID_ARGUMENT;
		}

		if (size == (mach_vm_offset_t)0)
		{
			return KERN_SUCCESS;
		}

		ret = munmap((void*)address, size);

		if (ret == -1)
			return KERN_FAILURE;

		return KERN_SUCCESS;
	}
}

// x86Sim: purgeable memory. Darling never purges anything (VM_FLAGS_PURGABLE allocations are
// plain anonymous memory), so every object is and stays nonvolatile: SET_STATE succeeds and
// reports the old state as VM_PURGABLE_NONVOLATILE ("not emptied"), GET_STATE reports it too.
// The unimplemented trap failed with KERN_FAILURE; Apple's SQLite page cache (purgeableCache*,
// vm_purgable_control on every chunk retain/unpin) then failed page fetches.
kern_return_t _kernelrpc_mach_vm_purgable_control_trap_impl(
				mach_port_name_t target,
				mach_vm_offset_t address,
				int control,
				int* state
)
{
	if (target != 0 && target != mach_task_self())
		return MACH_SEND_INVALID_DEST;

	switch (control)
	{
		// Align 1: 2 is VM_PURGABLE_PURGE_ALL and 3 VM_PURGABLE_SET_STATE_FROM_KERNEL (osfmk/mach/vm_purgable.h); they
		// were swapped. XNU's mach_vm_purgable_control (vm_user.c) refuses FROM_KERNEL from user space.
		case 0: // VM_PURGABLE_SET_STATE
		case 1: // VM_PURGABLE_GET_STATE
			if (state == NULL)
				return KERN_INVALID_ARGUMENT;
			*state = 0; // VM_PURGABLE_NONVOLATILE
			return KERN_SUCCESS;
		case 2: // VM_PURGABLE_PURGE_ALL
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
}

// x86Sim (Align 1): set_maximum for _kernelrpc_mach_vm_protect_trap: each mapping of [start, end) (from
// /proc/self/maps) gets its current protection & max. KERN_INVALID_ADDRESS if part of the range is unmapped (XNU).
static kern_return_t x86sim_protect_max(unsigned long start, unsigned long end, int max)
{
	struct simple_readline_buf rbuf;
	char line[512];
	unsigned long covered = start;
	int fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, "/proc/self/maps", 0 /* O_RDONLY */, 0);
	if (fd < 0)
		return KERN_SUCCESS; // can't look: leave it as is (never grant)
	__simple_readline_init(&rbuf);
	while (covered < end && __simple_readline(fd, &rbuf, line, sizeof(line)))
	{
		const char* p;
		unsigned long lo = __simple_atoi16(line, &p);
		unsigned long hi = __simple_atoi16(p + 1, &p);
		p++;
		if (hi <= covered)
			continue;
		if (lo >= end)
			break;
		if (lo > covered)
			break; // hole
		int cur = (p[0] == 'r' ? PROT_READ : 0) | (p[1] == 'w' ? PROT_WRITE : 0) | (p[2] == 'x' ? PROT_EXEC : 0);
		unsigned long b = hi < end ? hi : end;
		if ((cur & max) != cur)
			mprotect((void*)covered, b - covered, cur & max);
		covered = b;
	}
	sockuser_forget(fd); // (read with sys_read())
	LINUX_SYSCALL(__NR_close, fd);
	return covered >= end ? KERN_SUCCESS : KERN_INVALID_ADDRESS;
}

kern_return_t _kernelrpc_mach_vm_protect_trap_impl(
				mach_port_name_t target,
				mach_vm_address_t address,
				mach_vm_size_t size,
				boolean_t set_maximum,
				vm_prot_t new_protection
)
{
	int prot = 0;
	int ret;

	if (target != 0 && target != mach_task_self())
		return MACH_SEND_INVALID_DEST;

	if (new_protection & VM_PROT_READ)
		prot |= PROT_READ;
	if (new_protection & VM_PROT_WRITE)
		prot |= PROT_WRITE;
	if (new_protection & VM_PROT_EXECUTE)
		prot |= PROT_EXEC;

	// x86Sim (Align 1): XNU's vm_map_protect works on the whole pages the range touches and, with set_maximum, sets
	// the maximum protection and lowers the current one to it (current &= new max): it never grants a right.
	// set_maximum was ignored, so vm_protect(..., TRUE, VM_PROT_ALL) made read-only or guard pages writable.
	// Linux has no maximum protection: each mapping in the range keeps (its protection & new_protection).
	{
		unsigned long start = (unsigned long)address & ~4095UL;
		unsigned long end = ((unsigned long)address + size + 4095UL) & ~4095UL;
		if (size == 0)
			return KERN_SUCCESS;
		if (end < start)
			return KERN_INVALID_ARGUMENT;
		if (set_maximum)
			return x86sim_protect_max(start, end, prot);
		ret = mprotect((void*)start, end - start, prot);
	}
	if (ret == -1)
		return KERN_INVALID_ADDRESS; // XNU: an unmapped page in the range

	return KERN_SUCCESS;
}

static int prot_to_linux(int prot)
{
	// Linux PROT_* = BSD PROT_* for READ (1), WRITE (2), EXEC (4)
	return prot & 7;
}

kern_return_t _kernelrpc_mach_vm_map_trap_impl(
				mach_port_name_t target,
				mach_vm_offset_t *address,
				mach_vm_size_t size,
				mach_vm_offset_t mask,
				int flags,
				vm_prot_t cur_protection
)
{
	// We cannot allocate memory in other processes
	if (target != 0 && target != mach_task_self())
		return KERN_FAILURE;

	void* addr;
	int prot = 0;
	int posix_flags = MAP_ANON | MAP_PRIVATE;

	if (cur_protection & VM_PROT_READ)
		prot |= PROT_READ;
	if (cur_protection & VM_PROT_WRITE)
		prot |= PROT_WRITE;
	if (cur_protection & VM_PROT_EXECUTE)
		prot |= PROT_EXEC;

	// x86Sim (Align 1): XNU's vm_map_enter fails a fixed request without VM_FLAGS_OVERWRITE over anything already
	// mapped (KERN_NO_SPACE); MAP_FIXED replaced whatever was there, so a fixed allocation that should have failed
	// silently unmapped another allocation (libmalloc's xzone realloc-in-place asks for the segment after its own with
	// VM_FLAGS_FIXED and relies on the failure). Now MAP_FIXED_NOREPLACE unless OVERWRITE, and the failures return
	// KERN_NO_SPACE as XNU does (libmalloc's mvm_allocate_pages retries from the bottom on exactly that code).
	if ((flags >> 24) == VM_MEMORY_REALLOC && !(flags & VM_FLAGS_ANYWHERE))
		addr = (void*)__linux_mremap(((char*)*address) - 0x1000, 0x1000, 0x1000 + size, 0, NULL);
	else if (!(flags & VM_FLAGS_ANYWHERE) && !(flags & VM_FLAGS_OVERWRITE))
	{
		long r = LINUX_SYSCALL6(__NR_mmap, *address, size, prot_to_linux(prot),
			LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | 0x4000 /* LINUX_MAP_NORESERVE, as sys_mmap */
			| 0x100000 /* LINUX_MAP_FIXED_NOREPLACE */, -1, 0);
		if (r == -LINUX_EEXIST || r == -LINUX_ENOMEM)
			return KERN_NO_SPACE;
		if ((unsigned long)r > (unsigned long)-4096)
			return KERN_INVALID_ARGUMENT;
		if (r != (long)*address)
		{
			// a kernel before 4.17 took the flag as a hint
			LINUX_SYSCALL2(__NR_munmap, r, size);
			return KERN_NO_SPACE;
		}
		addr = (void*)r;
	}
	else
	{
		if (!(flags & VM_FLAGS_ANYWHERE))
			posix_flags |= MAP_FIXED;
		addr = mmap((void*)*address, size, prot, posix_flags, -1, 0);
	}
	
	if (addr == MAP_FAILED)
	{
		return KERN_NO_SPACE;
	}
	
	if (mask && ( ((uintptr_t)addr) & mask) != 0)
	{
		uintptr_t boundary, q, diff, iaddr;
		
		// Alignment was requested, but we couldn't get it the easy way
		munmap(addr, size);
		
		// This may not work for some crazy masks. Consider using __builtin_clz().
		boundary = mask + 1;
		
		iaddr = (uintptr_t)mmap((void*)*address, size + boundary, prot, posix_flags, -1, 0);
		if (iaddr == (uintptr_t) MAP_FAILED)
			return KERN_FAILURE;
		
		q = (iaddr + (boundary-1)) / boundary * boundary;
		diff = q - iaddr;
		
		if (diff > 0)
			munmap((void*)iaddr, diff);
		if (boundary - diff > 0)
			munmap((void*) (q + size), boundary - diff);
		
		addr = (void*) q;
	}

	*address = (uintptr_t)addr;
	return KERN_SUCCESS;
}

kern_return_t _kernelrpc_mach_port_allocate_trap_impl(
				mach_port_name_t target,
				mach_port_right_t right,
				mach_port_name_t *name
)
{
	int code;

	// the server puts the new receive right in shared-queue mode only for a task with a region
	if (right == MACH_PORT_RIGHT_RECEIVE)
		mach_sq_prepare();

	code = dserver_rpc_mach_port_allocate(target, right, name);

	if (code < 0) {
		__simple_printf("mach_port_allocate failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}


kern_return_t _kernelrpc_mach_port_destroy_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name
)
{
	int code = dserver_rpc_mach_port_destruct(target, name, 0, 0);

	if (code < 0) {
		__simple_printf("mach_port_destroy failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_deallocate_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name
)
{
	int code = dserver_rpc_mach_port_deallocate(target, name);

	if (code < 0) {
		__simple_printf("mach_port_deallocate failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_mod_refs_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name,
				mach_port_right_t right,
				mach_port_delta_t delta
)
{
	int code = dserver_rpc_mach_port_mod_refs(target, name, right, delta);

	if (code < 0) {
		__simple_printf("mach_port_deallocate failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_move_member_trap_impl(
				mach_port_name_t target,
				mach_port_name_t member,
				mach_port_name_t after
)
{
	int code = dserver_rpc_mach_port_move_member(target, member, after);

	if (code < 0) {
		__simple_printf("mach_port_move_member failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_insert_right_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name,
				mach_port_name_t poly,
				mach_msg_type_name_t polyPoly
)
{
	int code = dserver_rpc_mach_port_insert_right(target, name, poly, polyPoly);

	if (code < 0) {
		__simple_printf("mach_port_insert_right failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_insert_member_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name,
				mach_port_name_t pset
)
{
	int code = dserver_rpc_mach_port_insert_member(target, name, pset);

	if (code < 0) {
		__simple_printf("mach_port_insert_member failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_extract_member_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name,
				mach_port_name_t pset
)
{
	int code = dserver_rpc_mach_port_extract_member(target, name, pset);

	if (code < 0) {
		__simple_printf("mach_port_extract_member failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_construct_trap_impl(
				mach_port_name_t target,
				mach_port_options_t *options,
				uint64_t context,
				mach_port_name_t *name
)
{
	int code;

	mach_sq_prepare();

	code = dserver_rpc_mach_port_construct(target, options, context, name);

	if (code < 0) {
		__simple_printf("mach_port_construct failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_destruct_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name,
				mach_port_delta_t srdelta,
				uint64_t guard
)
{
	int code = dserver_rpc_mach_port_destruct(target, name, srdelta, guard);

	if (code < 0) {
		__simple_printf("mach_port_destruct failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_guard_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name,
				uint64_t guard,
				boolean_t strict
)
{
	int code = dserver_rpc_mach_port_guard(target, name, guard, strict);

	if (code < 0) {
		__simple_printf("mach_port_guard failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t _kernelrpc_mach_port_unguard_trap_impl(
				mach_port_name_t target,
				mach_port_name_t name,
				uint64_t guard
)
{
	int code = dserver_rpc_mach_port_unguard(target, name, guard);

	if (code < 0) {
		__simple_printf("mach_port_unguard failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t thread_get_special_reply_port_impl(void)
{
	unsigned int port_name;
	if (dserver_rpc_thread_get_special_reply_port(&port_name) != 0) {
		port_name = MACH_PORT_NULL;
	}
	return port_name;
};

kern_return_t _kernelrpc_mach_port_request_notification_impl(
	ipc_space_t task,
	mach_port_name_t name,
	mach_msg_id_t msgid,
	mach_port_mscount_t sync,
	mach_port_name_t notify,
	mach_msg_type_name_t notifyPoly,
	mach_port_name_t* previous
)
{
	int code = dserver_rpc_mach_port_request_notification(task, name, msgid, sync, notify, notifyPoly, previous);

	if (code < 0) {
		__simple_printf("mach_port_request_notification failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
};

kern_return_t _kernelrpc_mach_port_get_attributes_impl(
	mach_port_name_t target,
	mach_port_name_t name,
	mach_port_flavor_t flavor,
	mach_port_info_t port_info_out,
	mach_msg_type_number_t* port_info_outCnt
)
{
	int code = dserver_rpc_mach_port_get_attributes(target, name, flavor, port_info_out, port_info_outCnt);

	if (code < 0) {
		__simple_printf("mach_port_get_attributes failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
};

kern_return_t _kernelrpc_mach_port_type_impl(
	ipc_space_t task,
	mach_port_name_t name,
	mach_port_type_t* ptype
)
{
	int code = dserver_rpc_mach_port_type(task, name, ptype);

	if (code < 0) {
		__simple_printf("mach_port_type failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
};

// x86Sim: for iokitd (see host_darling_set_io_master_port in darlingserver)
VISIBLE
kern_return_t __darling_set_io_master_port(mach_port_name_t port)
{
	int code = dserver_rpc_set_io_master_port(port);
	return code < 0 ? KERN_FAILURE : code;
}

// x86Sim: darlingserver has no bank attribute manager, so a voucher made only of
// bank attributes cannot be created. Such a voucher carries no other state; return
// the empty voucher (MACH_VOUCHER_NULL), as XNU does for empty recipes. libdispatch
// asks for one for every process and copes with a null task voucher.
static bool recipes_only_bank(const void* recipes, int recipes_size)
{
	const char* p = recipes;
	const char* end = p + recipes_size;

	if (recipes_size <= 0)
		return false;
	while (p < end)
	{
		const mach_voucher_attr_recipe_data_t* r = (const mach_voucher_attr_recipe_data_t*) p;
		if ((const char*) (r + 1) > end || r->key != MACH_VOUCHER_ATTR_KEY_BANK)
			return false;
		p += sizeof(*r) + r->content_size;
	}
	return true;
}

kern_return_t host_create_mach_voucher_impl(mach_port_name_t host, void* recipes, int recipes_size, mach_port_name_t* voucher)
{
	int code = dserver_rpc_host_create_mach_voucher(host, recipes, recipes_size, voucher);

	if (code < 0) {
		__simple_printf("host_create_mach_voucher failed (internally): %d\n", code);
		__simple_abort();
	}

	if (code != KERN_SUCCESS && recipes_only_bank(recipes, recipes_size)) {
		*voucher = MACH_PORT_NULL;
		return KERN_SUCCESS;
	}

	return code;
}

kern_return_t macx_swapon_impl(
				uint64_t filename,
				int flags,
				int size,
				int priority)
{
	UNIMPLEMENTED_TRAP();
	return KERN_FAILURE;
}

kern_return_t macx_swapoff_impl(
				uint64_t filename,
				int flags)
{
	UNIMPLEMENTED_TRAP();
	return KERN_FAILURE;
}

kern_return_t macx_triggers_impl(
				int hi_water,
				int low_water,
				int flags,
				mach_port_t alert_port)
{
	UNIMPLEMENTED_TRAP();
	return KERN_FAILURE;
}

kern_return_t macx_backing_store_suspend_impl(
				boolean_t suspend)
{
	UNIMPLEMENTED_TRAP();
	return KERN_FAILURE;
}

kern_return_t macx_backing_store_recovery_impl(
				int pid)
{
	UNIMPLEMENTED_TRAP();
	return KERN_FAILURE;
}

extern void __linux_sched_yield();
boolean_t swtch_pri_impl(int pri)
{
	__linux_sched_yield();
	return 0;
}

boolean_t swtch_impl(void)
{
	__linux_sched_yield();
	return 0;
}

extern int __linux_nanosleep(struct timespec* tv, struct timespec* rem);
#ifndef SWITCH_OPTION_DISPATCH_CONTENTION
#define SWITCH_OPTION_DISPATCH_CONTENTION 3
#define SWITCH_OPTION_OSLOCK_DEPRESS 4
#define SWITCH_OPTION_OSLOCK_WAIT 5
#endif
kern_return_t syscall_thread_switch_impl(
				mach_port_name_t thread_name,
				int option,
				mach_msg_timeout_t option_time)
{
	unsigned long long ns;

	// As in XNU's thread_switch(): the wait options block for option_time
	// (milliseconds, microseconds for DISPATCH_CONTENTION); the others only
	// give up the CPU.
	switch (option) {
	case SWITCH_OPTION_NONE:
	case SWITCH_OPTION_DEPRESS:
	case SWITCH_OPTION_OSLOCK_DEPRESS:
		ns = 0;
		break;
	case SWITCH_OPTION_WAIT:
	case SWITCH_OPTION_OSLOCK_WAIT:
		ns = option_time * 1000000ULL;
		break;
	case SWITCH_OPTION_DISPATCH_CONTENTION:
		ns = option_time * 1000ULL;
		break;
	default:
		return KERN_INVALID_ARGUMENT;
	}

	if (ns == 0) {
		__linux_sched_yield();
	} else {
		struct timespec tv = {
			.tv_sec = ns / 1000000000ULL,
			.tv_nsec = ns % 1000000000ULL
		};
		__linux_nanosleep(&tv, &tv);
	}

	// TODO: we could implement this with yield_to() in LKM
	return KERN_SUCCESS;
}

mach_port_name_t task_self_trap_impl(void)
{
	unsigned int port_name;
	if (dserver_rpc_task_self_trap(&port_name) != 0) {
		port_name = MACH_PORT_NULL;
	}
	return port_name;
}

/*
 *	Obsolete interfaces.
 */

kern_return_t task_for_pid_impl(
				mach_port_name_t target_tport,
				int pid,
				mach_port_name_t *t)
{
	int code = dserver_rpc_task_for_pid(target_tport, pid, t);

	if (code < 0) {
		__simple_printf("task_for_pid failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t task_name_for_pid_impl(
				mach_port_name_t target_tport,
				int pid,
				mach_port_name_t *tn)
{
	int code = dserver_rpc_task_name_for_pid(target_tport, pid, tn);

	if (code < 0) {
		__simple_printf("task_name_for_pid failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t pid_for_task_impl(
				mach_port_name_t t,
				int *x)
{
	int code = dserver_rpc_pid_for_task(t, x);

	if (code < 0) {
		__simple_printf("pid_for_task failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

// x86Sim: hand out `count` consecutive activity ids (libdispatch reserves blocks of
// them for tracing and crashes without). XNU uses one global counter; here the pid in
// the high bits keeps ids from different processes apart. Ids stay below 2^56
// (firehose activity id mask) and are never 0.
extern long sys_getpid(void);

kern_return_t mach_generate_activity_id_impl(mach_port_name_t task, int count, uint64_t* id)
{
	static uint64_t next = 0;
	uint64_t first;

	if (count <= 0 || count > 1024 || id == NULL)
		return KERN_INVALID_ARGUMENT;

	first = __atomic_fetch_add(&next, (uint64_t) count, __ATOMIC_RELAXED);
	*id = (((uint64_t) sys_getpid() & 0xffffff) << 32) + first + 1;
	return KERN_SUCCESS;
}

mach_port_name_t mk_timer_create_impl(void)
{
	unsigned int port_name;
	if (dserver_rpc_mk_timer_create(&port_name) < 0) {
		port_name = MACH_PORT_NULL;
	}
	return port_name;
}

kern_return_t mk_timer_destroy_impl(mach_port_name_t name)
{
	int code = dserver_rpc_mk_timer_destroy(name);

	if (code < 0) {
		__simple_printf("mk_timer_destroy failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

kern_return_t mk_timer_arm_impl(mach_port_name_t name, uint64_t expire_time)
{
	int code = dserver_rpc_mk_timer_arm(name, expire_time);

	if (code < 0) {
		__simple_printf("mk_timer_arm failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}

// x86Sim: mach trap 95 (mk_timer_arm_leeway) was unimplemented ("Unimplemented mach trap (95)"), so a timer armed with it
// never fired. SpringBoard's status-bar clock is driven by one (SpringBoardFoundation's SBFMachNextMinuteDateProvider
// arms an mk_timer for the next minute with mk_timer_arm_leeway): the time stayed at the boot minute. The deadline is in
// mach_absolute_time() units, or mach_continuous_time() with MK_TIMER_CONTINUOUS; both are the same clock here (no
// sleep), so it is armed as mk_timer_arm(). The leeway only lets XNU coalesce; MK_TIMER_CRITICAL only picks a queue.
kern_return_t mk_timer_arm_leeway_impl(mach_port_name_t name, uint64_t mk_timer_flags, uint64_t expire_time, uint64_t mk_leeway)
{
	(void) mk_timer_flags;
	(void) mk_leeway;
	return mk_timer_arm_impl(name, expire_time);
}

kern_return_t mk_timer_cancel_impl(mach_port_name_t name, uint64_t *result_time)
{
	int code = dserver_rpc_mk_timer_cancel(name, result_time);

	if (code < 0) {
		__simple_printf("mk_timer_cancel failed (internally): %d\n", code);
		__simple_abort();
	}

	return code;
}
