#ifndef LINUX_GETUID_H
#define LINUX_GETUID_H

#include <stdint.h>

long sys_getuid(void);

void __getuidgid(int32_t* uid, int32_t* gid);
long __setuidgid(int32_t uid, int32_t gid);

// how __change_ids() changes them: `how` of the server's change_ids call
enum dserver_change_ids_how {
	change_ids_setuid = 0,
	change_ids_seteuid = 1,
	change_ids_setreuid = 2,
	change_ids_setgid = 3,
	change_ids_setegid = 4,
	change_ids_setregid = 5,
};
long __change_ids(enum dserver_change_ids_how how, int32_t first, int32_t second);

void __getrealids(int32_t* uid, int32_t* gid);
long __setrealids(int32_t uid, int32_t gid);

// Whether files have owners for this process, and permission bits count: for people's accounts (501 on). Root and the
// system's service accounts keep root's reach and see every file as their own: Apple's daemons count on owners that
// were not kept until chown did anything, and on folders macOS makes for them at installation.
int __files_have_owners(void);

#endif // LINUX_GETUID_H
