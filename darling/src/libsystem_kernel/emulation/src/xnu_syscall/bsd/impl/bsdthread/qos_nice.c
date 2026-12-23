// Threads' QoS classes, as Linux nice values.
//
// XNU schedules by QoS: an app's main thread is user-interactive, a background daemon's work is not. Here every thread
// ran at the same nice value, so what must be prompt waited its turn behind all the work of a booting system.
//
// The values are close together: a thread that holds a lock isn't raised to the priority of the one waiting for it, as
// XNU's turnstiles do, so a low one must still get its share.
//
// The nice value a program starts with tells what it was spawned as (posix_spawnattr's process type), as nothing else
// reaches it across its exec: see the BASE_ values. Any other value is the user's own nice, which the threads' values
// are relative to.

#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/qos_nice.h>

#include <stdint.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#define BASE_APP        (-7)
#define BASE_DAEMON     1   // no more than the default QoS
#define BASE_BACKGROUND 11  // no more than the background QoS

// spawn_internal.h
#define POSIX_SPAWN_PROC_TYPE_MASK               0x0F00
#define POSIX_SPAWN_PROC_TYPE_APP_DEFAULT        0x0100
#define POSIX_SPAWN_PROC_TYPE_APP_TAL            0x0200
#define POSIX_SPAWN_PROC_TYPE_DAEMON_STANDARD    0x0300
#define POSIX_SPAWN_PROC_TYPE_DAEMON_INTERACTIVE 0x0400
#define POSIX_SPAWN_PROC_TYPE_DAEMON_BACKGROUND  0x0500
#define POSIX_SPAWN_PROC_TYPE_DAEMON_ADAPTIVE    0x0600

static bool enabled = false; // (only where a thread may be raised again: a lowered one would stay so otherwise)
static int base = 0; // what this process's next program starts with
static int user_nice = 0;
static int ceiling = QOS_NICE_USER_INTERACTIVE;
static bool process_bg = false;

static int get_nice(void)
{
	// (the system call's answer is 20 - nice)
	int ret = LINUX_SYSCALL(__NR_getpriority, 0 /* PRIO_PROCESS */, 0);
	return ret < 0 ? 0 : 20 - ret;
}

static int set_nice(int value)
{
	// (the calling thread's only: on Linux each has its own)
	return LINUX_SYSCALL(__NR_setpriority, 0 /* PRIO_PROCESS */, 0, value);
}

static void apply(int qos)
{
	static const int8_t values[] = {
		[QOS_NICE_UNSPECIFIED] = 0,
		[QOS_NICE_MAINTENANCE] = 8,
		[QOS_NICE_BACKGROUND] = 6,
		[QOS_NICE_UTILITY] = 3,
		[QOS_NICE_LEGACY] = 0,
		[QOS_NICE_USER_INITIATED] = -3,
		[QOS_NICE_USER_INTERACTIVE] = -6,
	};
	int value;

	if (!enabled)
		return;
	if (qos <= QOS_NICE_UNSPECIFIED || qos > QOS_NICE_USER_INTERACTIVE)
		qos = QOS_NICE_LEGACY;
	if (qos > ceiling)
		qos = ceiling;
	if (process_bg && qos > QOS_NICE_BACKGROUND)
		qos = QOS_NICE_BACKGROUND;
	value = user_nice + values[qos];
	set_nice(value < -20 ? -20 : value > 19 ? 19 : value);
}

void qos_nice_register(void)
{
	static bool registered = false;

	// (the value the program started with can be read once: this changes it)
	if (registered)
		return;
	registered = true;
	base = get_nice();
	enabled = base <= -20 || set_nice(base - 1) == 0;
	user_nice = 0;
	if (base == BASE_DAEMON)
		ceiling = QOS_NICE_LEGACY;
	else if (base == BASE_BACKGROUND)
		ceiling = QOS_NICE_BACKGROUND;
	else if (base != BASE_APP)
		user_nice = base;
	apply(base == BASE_APP ? QOS_NICE_USER_INTERACTIVE : QOS_NICE_LEGACY);
}

void qos_nice_thread(int thread_qos)
{
	apply(thread_qos);
}

void qos_nice_priority(unsigned long priority)
{
	// (the class's bit, above the relative priority)
	unsigned int bits = (priority >> 8) & 0x3f;
	int qos = QOS_NICE_UNSPECIFIED;

	if (priority & 0x02000000 /* _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG */)
		qos = QOS_NICE_MANAGER;
	else if (bits != 0)
		qos = __builtin_ctz(bits) + 1;
	apply(qos);
}

void qos_nice_process_bg(bool on)
{
	process_bg = on;
	apply(QOS_NICE_LEGACY);
}

void qos_nice_postfork_child(void)
{
	process_bg = false;
	ceiling = QOS_NICE_USER_INTERACTIVE;
	base = user_nice;
}

void qos_nice_spawned(int apptype)
{
	if (user_nice != 0)
		return;
	switch (apptype & POSIX_SPAWN_PROC_TYPE_MASK)
	{
		case POSIX_SPAWN_PROC_TYPE_APP_DEFAULT:
		case POSIX_SPAWN_PROC_TYPE_APP_TAL:
			base = BASE_APP;
			break;
		case POSIX_SPAWN_PROC_TYPE_DAEMON_STANDARD:
		case POSIX_SPAWN_PROC_TYPE_DAEMON_ADAPTIVE:
			base = BASE_DAEMON;
			break;
		case POSIX_SPAWN_PROC_TYPE_DAEMON_BACKGROUND:
			base = BASE_BACKGROUND;
			break;
		case POSIX_SPAWN_PROC_TYPE_DAEMON_INTERACTIVE:
			base = 0;
			break;
	}
}

void qos_nice_exec(void)
{
	if (enabled)
		set_nice(base);
}

int qos_nice_set_user(int value)
{
	int ret;

	value = value < -20 ? -20 : value > 19 ? 19 : value;
	ret = set_nice(value);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	base = user_nice = value;
	return 0;
}

int qos_nice_get_user(void)
{
	return enabled ? user_nice : get_nice();
}
