#ifndef LINUX_GETUID_H
#define LINUX_GETUID_H

#include <stdint.h>

long sys_getuid(void);

void __getuidgid(int32_t* uid, int32_t* gid);
long __setuidgid(int32_t uid, int32_t gid);
long __seteuid_keeping_real(int32_t euid);
long __setuid_real_too(int32_t uid);
void __getrealids(int32_t* uid, int32_t* gid);
long __setrealids(int32_t uid, int32_t gid);

// Whether files have owners for this process, and permission bits count: for people's accounts (501 on). Root and the
// system's service accounts keep root's reach and see every file as their own: Apple's daemons count on owners that
// were not kept until chown did anything, and on folders macOS makes for them at installation.
int __files_have_owners(void);

#endif // LINUX_GETUID_H
