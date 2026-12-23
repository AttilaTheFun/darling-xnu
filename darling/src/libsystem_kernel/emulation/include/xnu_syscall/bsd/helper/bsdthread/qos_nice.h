#ifndef _DARLING_EMULATION_BSDTHREAD_QOS_NICE_H
#define _DARLING_EMULATION_BSDTHREAD_QOS_NICE_H

#include <stdbool.h>

// Threads' QoS classes, as Linux nice values (see qos_nice.c)

// XNU's thread QoS (osfmk/mach/thread_policy_private.h)
enum {
	QOS_NICE_UNSPECIFIED = 0,
	QOS_NICE_MAINTENANCE = 1,
	QOS_NICE_BACKGROUND = 2,
	QOS_NICE_UTILITY = 3,
	QOS_NICE_LEGACY = 4,
	QOS_NICE_USER_INITIATED = 5,
	QOS_NICE_USER_INTERACTIVE = 6,
	QOS_NICE_MANAGER = QOS_NICE_USER_INITIATED, // the event manager's thread
};

// on a program's main thread, once
void qos_nice_register(void);
// the calling thread's QoS
void qos_nice_thread(int thread_qos);
// the same, from a pthread_priority_t
void qos_nice_priority(unsigned long priority);
// the calling process's PRIO_DARWIN_BG (its other threads follow when their QoS is next set)
void qos_nice_process_bg(bool on);

// in a fork's child, which isn't the app or the daemon its parent is
void qos_nice_postfork_child(void);
// in the child of a spawn: what the spawn attributes make of it
void qos_nice_spawned(int apptype);
// before an exec: the new program starts with the process's value, not with the calling thread's
void qos_nice_exec(void);

// setpriority and getpriority for the calling process
int qos_nice_set_user(int value);
int qos_nice_get_user(void);

#endif // _DARLING_EMULATION_BSDTHREAD_QOS_NICE_H
