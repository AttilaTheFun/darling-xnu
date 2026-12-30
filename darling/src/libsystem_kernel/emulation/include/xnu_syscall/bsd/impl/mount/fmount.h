#ifndef LINUX_FMOUNT_H
#define LINUX_FMOUNT_H

long sys_fmount(const char* type, int fd, int flags, const void* data);

#endif // LINUX_FMOUNT_H
