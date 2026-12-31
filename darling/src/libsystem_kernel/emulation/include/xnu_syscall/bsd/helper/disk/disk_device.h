#ifndef DARLING_DISK_DEVICE_H
#define DARLING_DISK_DEVICE_H

#include <stdbool.h>

//
// Disks: /dev/disk4, /dev/rdisk4 and /dev/disk4s1, the block and the character devices of a disk image that iokitd's driver
// has attached. A disk's blocks are an ordinary file, DISK_FILES/disk4, only to read, in a folder that is root's. What stands in /dev is an empty file,
// which has the device's owner and mode, so that Linux says who may open it. Both kinds of file are told by their time of
// change: DISK_STAMP is its seconds, and its nanoseconds are DISK_STAMP too with, in their lowest places, the device's minor
// number, whether it is the character device, and the size of a block. (iokitd's src/DiskImages.mm makes them.)
//

#define DISK_FILES "/private/var/db/juicebox-disks/" // (as macOS says it)
#define DISK_STAMP 913000000u
#define DISK_EJECTED 01000 // (a permission bit of the blocks' file, set by DKIOCEJECT)
#define DISK_STAMP_OF(minor, raw, block_shift) (DISK_STAMP + ((minor) << 4 | (raw) << 3 | ((block_shift) - 9)))

struct linux_stat;

/**
 * Whether a file is one of a disk's, and then what a Mac says of the device: st_mode and st_rdev (its size is 0).
 */
bool disk_device_stat(const struct linux_stat* file, unsigned int* mode, int* rdev);

/**
 * For an open descriptor, before the above: whether it was the character device that was opened.
 */
void disk_device_stat_fd(int fd, struct linux_stat* file);

/**
 * Opens a disk by its (expanded) path in /dev, which leaves `*result` a descriptor of its blocks or a negative BSD errno.
 *
 * @retval `false` if the path is no disk's; nothing was done
 */
bool disk_device_open(const char* path, int linux_flags, long* result);

/** What a disk's descriptor is asked with ioctl (<sys/disk.h>). */
int disk_device_ioctl(int fd, unsigned int command, void* argument, int* result);

#endif // DARLING_DISK_DEVICE_H
