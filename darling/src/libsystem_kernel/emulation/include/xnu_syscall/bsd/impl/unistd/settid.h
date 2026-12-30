#ifndef LINUX_SETTID_H
#define LINUX_SETTID_H

#include <stdbool.h>
#include <stdint.h>

long sys_settid(int uid, int gid);

// whether the calling thread has assumed an identity with settid(), and which
bool __assumed_ids(int32_t* uid, int32_t* gid);
// the calling thread makes another, with this pthread object: that one has the identity too, once it says that it started
// (false: no room for it, and the thread mustn't be made). If it couldn't be made, what waits for it goes
bool __assumed_ids_pass_on(void* pthread);
void __assumed_ids_not_started(void* pthread);
void __assumed_ids_thread_start(void* pthread);

// In the child after a fork: no thread there has assumed an identity
void __assumed_ids_postfork_child(void);
// ... but if the thread that forked had one, the child is that user altogether (once it has checked in with the server)
void __assumed_ids_to_child(int32_t uid, int32_t gid);
// the calling thread ends: its assumed identity goes with it
void __assumed_ids_thread_exit(void);

#endif // LINUX_SETTID_H
