#ifndef DARLING_DISK_VOLUME_H
#define DARLING_DISK_VOLUME_H

//
// The volume of an attached disk image (disk_device.h): for Linux a FUSE mount, whose files a program outside of the guest reads
// from the disk's blocks (it waits at DISK_VOLUMES, and is handed them open: it goes by no name and by nobody's word). The mount's type says what macOS wants to know and Linux doesn't keep:
// "fuse.hfs.<statfs' f_flags>.<the macOS user it belongs to>", both in hexadecimal.
//

#define DISK_VOLUMES "/tmp/macos-disks.sock"

/**
 * Mounts a disk's volume, always to read only, without devices and without set-user-ID.
 *
 * @param disk  the disk's name, "disk4s1"
 * @param blocks its blocks, open: whose they are, that user the program outside becomes to read them
 * @param on    a folder's Linux path without links
 * @param flags macOS' (MNT_...)
 * @param owner the macOS user whose disk it is: who is said to have mounted it. Its files are all of that user (the owners in
 *              the image mean nothing here)
 * @retval `0`, or a negative Linux errno
 */
long disk_volume_mount(const char* disk, int blocks, const char* on, unsigned int flags, unsigned int owner);

/** Whether that is the type of such a mount (in /proc/self/mounts) */
int disk_volume_is(const char* type, unsigned int* flags, unsigned int* owner);

#endif // DARLING_DISK_VOLUME_H
