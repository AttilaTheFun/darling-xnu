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

#endif // LINUX_GETUID_H
