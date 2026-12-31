#ifndef LINUX_MOUNT_H
#define LINUX_MOUNT_H

long sys_mount(const char* type, const char* path, int flags, const void* data);
long sys_mac_mount(const char* type, const char* path, int flags, const void* data, const void* label);

#endif // LINUX_MOUNT_H
