// x86Sim (RAM 2): jetsam bands and dirty tracking, recorded for the Linux-side jetsam (cli/libexec/jetsam.py).
//
// A device's memorystatus keeps each process in a priority band: launchd puts a daemon's band in its spawn attributes
// (posix_spawnattr_setjetsam_ext), RunningBoard moves apps and extensions between bands as they go foreground,
// background or suspended (memorystatus_control MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES), and a daemon that launchd
// lets exit when clean (EnablePressuredExit) is dirty-tracked (proc_track_dirty / proc_set_dirty, PROC_INFO_CALL_DIRTYCONTROL):
// while it is clean with PROC_DIRTY_ALLOWS_IDLE_EXIT the kernel holds it in the idle band, and jetsam kills the idle
// band first when memory runs short. All of this returned 0 and did nothing here, so nothing was ever reclaimed: an
// app in the background that RunningBoard never suspended (Maps) and every daemon a boot's launch events started
// (Siri's, Wallet's, ~1 GB) stayed resident.
//
// Recorded per process as /private/var/run/x86sim-jetsam/<pid> (rewritten at each change; mtime = when), one line:
//     <priority> <dirty flags> <user_data> <darwin bg> <darwin role>
// priority -1 = never set; dirty flags = PROC_DIRTY_TRACKED|ALLOWS_IDLE_EXIT|IS_DIRTY as proc_get_dirty reports them;
// darwin bg = 1 while RunningBoard has the process backgrounded (setpriority PRIO_DARWIN_PROCESS, PRIO_DARWIN_BG),
// 0 once it is brought back, -1 never set; darwin role = setpriority(PRIO_DARWIN_ROLE) (UI_FOCAL 1, UI 2, NON_UI 3 =
// off screen, UI_NON_FOCAL 4, TAL_LAUNCH 5, DARWIN_BG 6; -1 never set). (The simulator's RunningBoard sets no jetsam bands: this is how an app that
// is in the background but not suspended, e.g. Maps, is told from the foreground one.)
// jetsam.py applies the policy (which bands to reclaim, when). The directory is cleared at each boot (boot-a64.sh).
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/csops.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockuser.h>
#include <stdint.h>
#include <sys/errno.h>

#define JS_DIR "/private/var/run/x86sim-jetsam"

// proc_info.h (PRIVATE)
#define DC_TRACK 1
#define DC_SET 2
#define DC_GET 3
#define DC_CLEAR 4
#define PD_TRACK 0x1
#define PD_ALLOW_IDLE_EXIT 0x2
#define PD_DEFER 0x4
#define PD_DEFER_ALWAYS 0x10
#define PD_TRACKED 0x1
#define PD_ALLOWS_IDLE_EXIT 0x2
#define PD_IS_DIRTY 0x4

// A file is one line, always as long and written in place: the priority, the dirty flags, the user data, whether it is
// in the background, its role. The first is as wide as any number of its kind, so the flags (one digit) are always the
// character at JS_DIRTY, which a process changes for itself in memory (js_own).
#define JS_LENGTH 64
#define JS_DIRTY 12

struct js_state { long priority; long dirty; uint64_t user_data; long bg; long role; };

static void js_path(char* path, int pid)
{
	__simple_sprintf(path, JS_DIR "/%d", pid);
}

static long parse_num(const char** p)
{
	long v = 0, neg = 0;
	while (**p == ' ' || **p == '\n') (*p)++;
	if (**p == '-') { neg = 1; (*p)++; }
	while (**p >= '0' && **p <= '9') { v = v * 10 + (**p - '0'); (*p)++; }
	return neg ? -v : v;
}

// The files here are opened and closed within one call, so nothing can watch their descriptors: sys_close's search of
// every kqueue, and the rest it does for a program's own descriptors, would be for nothing, twice at each edge of an XPC
// transaction.
static void js_close(int fd)
{
	sockuser_forget(fd); // (sys_read() and sys_write() looked at it)
	LINUX_SYSCALL1(__NR_close, fd);
}

static void js_read(int pid, struct js_state* st)
{
	char path[96], buf[96];
	st->priority = -1;
	st->dirty = 0;
	st->user_data = 0;
	st->bg = -1;
	st->role = -1;
	js_path(path, pid);
	long fd = sys_openat(-2 /* AT_FDCWD */, path, 0 /* O_RDONLY */, 0);
	if (fd < 0)
		return;
	long n = sys_read(fd, buf, sizeof(buf) - 1);
	js_close(fd);
	if (n <= 0)
		return;
	buf[n] = 0;
	const char* p = buf;
	st->priority = parse_num(&p);
	st->dirty = parse_num(&p);
	st->user_data = (uint64_t)parse_num(&p);
	while (*p == ' ') p++;
	if ((*p >= '0' && *p <= '9') || *p == '-')
		st->bg = parse_num(&p);
	while (*p == ' ') p++;
	if ((*p >= '0' && *p <= '9') || *p == '-')
		st->role = parse_num(&p);
}

static void js_write(int pid, const struct js_state* st)
{
	char path[96], buf[96];
	js_path(path, pid);
	// (written over in place, always as long, and never cut to nothing first: Linux starts writing a file that was
	// emptied and filled again to the disk as it is closed, and this is written at every edge of an XPC transaction)
	long fd = sys_openat(-2, path, 0x1 | 0x200 /* O_WRONLY|O_CREAT */, 0644);
	if (fd == -2 /* ENOENT: no directory yet */)
	{
		sys_mkdir(JS_DIR, 0755);
		fd = sys_openat(-2, path, 0x1 | 0x200, 0644);
	}
	if (fd < 0)
		return;
	char priority[16];
	__simple_sprintf(priority, "%d", (int)st->priority);
	int length = 0, digits = __simple_strlen(priority);
	while (length < JS_DIRTY - 1 - digits)
		buf[length++] = ' ';
	__simple_sprintf(buf + length, "%s %d %d %d %d\n", priority, (int)st->dirty & 7, (int)st->user_data, (int)st->bg,
		(int)st->role);
	length = __simple_strlen(buf);
	while (length < JS_LENGTH)
		buf[length++] = ' ';
	sys_write(fd, buf, length);
	js_close(fd);
}

// This process's own file, mapped, or NULL (it has none yet). A process that serves XPC says it is dirty and clean again
// for every transaction (diagnosticd, taking a simulator's log entries, 3,800 times a second): opening, reading and
// writing the file each time was most of what such a process did.
static int own_pid;
static char* own_line;

static char* js_own(int me)
{
	if (__atomic_load_n(&own_pid, __ATOMIC_ACQUIRE) == me)
		return own_line;

	char path[96];
	js_path(path, me);
	long fd = sys_openat(-2, path, 0x2 /* O_RDWR */, 0);
	if (fd < 0)
		return 0;
	char last;
	long at = -1;
	if (LINUX_SYSCALL(__NR_pread64, fd, &last, 1, JS_LENGTH - 1) == 1)
		at = LINUX_SYSCALL(__NR_mmap, 0, JS_LENGTH, 3 /* read, write */, 1 /* MAP_SHARED */, fd, 0);
	js_close(fd);
	if (at < 0 && at > -4096)
		return 0;
	// (a fork's child leaves its parent's mapping where it is; two threads that get here at once each make one, and
	// either will do)
	own_line = (char*)at;
	__atomic_store_n(&own_pid, me, __ATOMIC_RELEASE);
	return (char*)at;
}

// posix_spawn's child (attributes with POSIX_SPAWN_JETSAM_SET): the band launchd gave the job.
void x86sim_jetsam_spawned(int priority)
{
	struct js_state st;
	int pid = (int)sys_getpid();
	js_read(pid, &st);
	st.priority = priority;
	js_write(pid, &st);
}

#define CS_OPS_ENTITLEMENTS_BLOB 7
#define ENTITLEMENTS_MAX (1024 * 1024)

// Whether this process may use memorystatus_control: root, or one with com.apple.private.memorystatus.
static int js_may_control(void)
{
	static const char wanted[] = "<key>com.apple.private.memorystatus</key>";
	const unsigned long length = sizeof(wanted) - 1;
	int may = 0;

	if (sys_geteuid() == 0)
		return 1;

	// (memory is only taken for the pages the blob fills)
	char* blob = (char*)LINUX_SYSCALL(__NR_mmap, 0, ENTITLEMENTS_MAX, 3 /* read, write */,
		0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
	if ((long)blob < 0 && (long)blob > -4096)
		return 0;
	if (sys_csops(0, CS_OPS_ENTITLEMENTS_BLOB, blob, ENTITLEMENTS_MAX) == 0)
	{
		const uint8_t* header = (const uint8_t*)blob + 4;
		unsigned long size = (unsigned long)header[0] << 24 | header[1] << 16 | header[2] << 8 | header[3];
		if (size > ENTITLEMENTS_MAX)
			size = ENTITLEMENTS_MAX;
		for (unsigned long at = 8; !may && at + length <= size; at++)
		{
			if (blob[at] != '<' || __builtin_memcmp(blob + at, wanted, length) != 0)
				continue;
			at += length;
			while (at < size && (blob[at] == ' ' || blob[at] == '\t' || blob[at] == '\r' || blob[at] == '\n'))
				at++;
			may = at + 5 <= size && __builtin_memcmp(blob + at, "<true", 5) == 0;
			break;
		}
	}
	LINUX_SYSCALL(__NR_munmap, (long)blob, ENTITLEMENTS_MAX);
	return may;
}

// MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES: no process has a memory limit here, which is -1 MB, not 0: WebKit gives a
// page's WebAssembly no more memory than its process' limit, so with 0 every WebAssembly.Memory failed with "Out of
// memory". A process that may not ask is told so (EPERM), as on a Mac, and WebKit then takes a limit of its own.
static long js_memlimit_properties(int32_t pid, void* buffer, unsigned long size)
{
	// memorystatus_memlimit_properties2_t; the first version is its first 16 bytes
	struct { int32_t active; uint32_t active_attr; int32_t inactive; uint32_t inactive_attr; uint32_t increase[2]; }
		const none = { -1, 0, -1, 0, { 0, 0 } };

	if (!js_may_control())
		return -EPERM;
	if (pid == 0 || buffer == 0 || (size != 16 && size != sizeof(none)))
		return -EINVAL;
	if (LINUX_SYSCALL(__NR_kill, pid, 0) == -3 /* ESRCH */)
		return -ESRCH;
	__builtin_memcpy(buffer, &none, size);
	return 0;
}

// x86Sim: memorystatus_control (440). Every command not named here succeeds, and reports nothing (0 bytes), as before
// (failing it made the user containermanagerd crash at startup); a band change is recorded.
long sys_memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void* buffer, unsigned long size)
{
	if (command == 8 /* MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES */)
		return js_memlimit_properties(pid, buffer, size);
	if (command != 2)
		x86sim_unsupported("memorystatus_control", command); // census: answered 0 / nothing
	// Align 1: the simulator's kernel is macOS's, built without CONFIG_JETSAM: memorystatus_control
	// (bsd/kern/kern_memorystatus.c) has no case for these there and fails them with EINVAL. RunningBoard asks
	// CONVERT_MEMLIMIT_MB (28) for its processes' limits: the 0 we answered read as a 0 MB limit.
	switch (command)
	{
		case 5:  // MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK
		case 6:  // MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT
		case 25: // MEMORYSTATUS_CMD_MARK_PROCESS_COALITION_SWAPPABLE
		case 26: // MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE
		case 28: // MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB
		case 36: // MEMORYSTATUS_CMD_REARM_MEMLIMIT
			return -EINVAL;
	}
	if (command == 2 /* MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES */ && pid > 0 && buffer != 0 && size >= 16)
	{
		struct { int32_t priority; uint64_t user_data; } const* pp = buffer;
		struct js_state st;
		js_read(pid, &st);
		if (st.priority != pp->priority)
		{
			st.priority = pp->priority;
			st.user_data = pp->user_data;
			js_write(pid, &st);
		}
	}
	return 0;
}

// proc_info(PROC_INFO_CALL_DIRTYCONTROL, pid, flavor, arg, buffer, buffersize): proc_track_dirty, proc_set_dirty,
// proc_get_dirty, proc_clear_dirty.
// A process's own proc_set_dirty runs at each XPC transaction edge: once it has a file, that is a store in memory.
long x86sim_dirtycontrol(int32_t pid, uint32_t flavor, uint64_t arg, void* buffer, int32_t bufsize)
{
	struct js_state st;
	int me = (int)sys_getpid();
	if (pid <= 0)
		pid = me;
	if (flavor == DC_SET && pid == me)
	{
		char* line = js_own(me);
		if (line != 0)
		{
			if (arg)
				__atomic_fetch_or(&line[JS_DIRTY], PD_IS_DIRTY, __ATOMIC_RELAXED);
			else
				__atomic_fetch_and(&line[JS_DIRTY], ~PD_IS_DIRTY, __ATOMIC_RELAXED);
			return 0;
		}
	}
	js_read(pid, &st);
	long was = st.dirty;
	switch (flavor)
	{
		case DC_TRACK:
			st.dirty = (st.dirty & PD_IS_DIRTY) | ((arg & PD_TRACK) ? PD_TRACKED : 0)
				| ((arg & PD_ALLOW_IDLE_EXIT) ? PD_ALLOWS_IDLE_EXIT : 0);
			break;
		case DC_SET:
			// xnu fails this with EINVAL for an untracked process; it always succeeded here, and still does (the
			// bit is recorded, jetsam.py only acts on tracked processes)
			st.dirty = arg ? (st.dirty | PD_IS_DIRTY) : (st.dirty & ~PD_IS_DIRTY);
			break;
		case DC_GET:
			// XNU returns the flags as the call's value: libproc's proc_get_dirty passes no buffer and reads the
			// return value. Requiring one failed every proc_get_dirty() with EINVAL (launchd_sim asserted at each
			// job's spawn and exit: "launchd_sim + 186336 ... 0x16"). A buffer, when given, still gets them.
			if (buffer != 0 && bufsize >= 4)
				*(uint32_t*)buffer = (uint32_t)st.dirty;
			return (long)(uint32_t)st.dirty;
		case DC_CLEAR:
			st.dirty &= ~(long)(arg & (PD_TRACKED | PD_ALLOWS_IDLE_EXIT | PD_IS_DIRTY));
			break;
		default:
			return -EINVAL;
	}
	if (st.dirty != was)
		js_write(pid, &st);
	return 0;
}

// setpriority(PRIO_DARWIN_PROCESS, pid, prio) (process/setpriority.c): RunningBoard backgrounds (PRIO_DARWIN_BG) and
// foregrounds (0) the processes it manages.
void x86sim_jetsam_darwin_bg(int pid, int prio)
{
	struct js_state st;
	if (pid <= 0)
		pid = (int)sys_getpid();
	js_read(pid, &st);
	long bg = (prio & 0x1000 /* PRIO_DARWIN_BG */) ? 1 : 0;
	if (st.bg != bg)
	{
		st.bg = bg;
		js_write(pid, &st);
	}
}

// setpriority(PRIO_DARWIN_ROLE, pid, role): the task role RunningBoard gives an app (foreground, background, ...).
void x86sim_jetsam_darwin_role(int pid, int role)
{
	struct js_state st;
	if (pid <= 0)
		pid = (int)sys_getpid();
	js_read(pid, &st);
	if (st.role != role)
	{
		st.role = role;
		js_write(pid, &st);
	}
}

// Align 1: syscalls the runtime makes that had no entry ("Unimplemented syscall", ENOSYS; census at boot).
// quotactl (165, searchd): no volume here has quotas: ENOTSUP, as XNU's quotactl for a mount without them.
long sys_x86sim_quotactl(void)
{
	return -ENOTSUP;
}

// proc_rlimit_control (446, coreaudiod & co.): wakeup / CPU / footprint-interval monitors (bsd/kern/kern_resource.c).
// Nothing monitors here: accepted (0), as XNU does for a valid flavor; an unknown flavor is EINVAL.
long sys_x86sim_proc_rlimit_control(int pid, int flavor, void* arg)
{
	if (flavor < 0 || flavor > 7)
		return -EINVAL;
	return 0;
}

// process_policy (323, installd, datamigrator: proc_set_cpumon_params / proc_disable_wakemon and the like, via
// libsystem's proc_* calls): CPU / wakeup monitors, background and app-type policies. Nothing here enforces them:
// changes are accepted (0) as XNU does for a valid request; a GET has nothing to report (EINVAL, as XNU for a policy
// with no state). Was ENOSYS ("Unimplemented syscall" in the census).
long sys_x86sim_process_policy(int scope, int action, int policy, int subtype, void* attrp, int pid,
	unsigned long long tid)
{
	if (action < 1 || action > 8)
		return -EINVAL;
	if (action == 4 /* PROC_POLICY_ACTION_GET */)
		return -EINVAL;
	return 0;
}

// telemetry (451, runningboardd): no telemetry subsystem: ENOTSUP (XNU without CONFIG_TELEMETRY).
long sys_x86sim_telemetry(void)
{
	return -ENOTSUP;
}

// thread_selfusage (482, searchd): the calling thread's CPU time in mach time units (XNU thread_get_runtime_self);
// Darling's mach time is nanoseconds (CLOCK_MONOTONIC), so CLOCK_THREAD_CPUTIME_ID (3) in ns.
uint64_t sys_x86sim_thread_selfusage(void)
{
	struct { long tv_sec; long tv_nsec; } ts;
	if (LINUX_SYSCALL(__NR_clock_gettime, 3, &ts) < 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
