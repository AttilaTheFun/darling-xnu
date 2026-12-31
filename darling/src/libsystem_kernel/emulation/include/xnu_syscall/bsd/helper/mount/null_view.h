#ifndef DARLING_NULL_VIEW_H
#define DARLING_NULL_VIEW_H

#include <stddef.h>

//
// A null view: what macOS' nullfs mounts for an app that was downloaded, which it runs from there at its first start
// ("translocation"). On <...>/T/AppTranslocation/<UUID>, an empty folder of the user's, appear a folder "d" and in it the
// app's folder, only to read. For Linux it is a small tmpfs with "d" in it and the app's folder bound into that.
//
// What these functions refuse binds programs that use macOS' calls, as the same checks in XNU do for a Mac's. They run in
// the calling process and are no barrier: that is the container or the box around the emulation.
//

#define NULL_VIEW_FLAGS 0x04101019 // statfs' f_flags: read-only, nosuid, nodev, local, dontbrowse, multilabel

struct null_view
{
	char on[1024];          // the Linux path it is mounted on
	char from[1024];        // the app's folder, as the program that asked for it named it
	unsigned int owner;     // the macOS user who asked for it
};

/**
 * Whether a line of /proc/self/mounts (fields unescaped) is a null view. It goes by what the mount itself has: its type,
 * its source, its options, and where it is. Fills *owner and *from (within `source`) if so.
 */
int null_view_is(const char* on, const char* type, const char* source, const char* options, unsigned int* owner, const char** from);

/**
 * Makes one: of the folder `source_fd`, called `from` (an absolute guest path; its last component is the name in the view),
 * on the folder `target_fd`, for the user `owner`. Files are looked at with the calling thread's file user.
 *
 * @retval `0`, or a negative Linux errno. Nothing is left of an attempt that failed, nor of one whose process ended.
 */
long null_view_make(int source_fd, const char* from, int target_fd, unsigned int owner);

/**
 * Takes away what is mounted on `on` (a Linux path without links), if that is a null view.
 *
 * @retval `1` if it is none (nothing was done), `0`, or a negative Linux errno
 */
long null_view_unmount(const char* on, int force, unsigned int user);

/**
 * Whether a null view shows a folder of the volume that is mounted on `volume` (a Linux path without links). The volume is in use
 * then, as on a Mac; Linux would unmount it and leave the view with it.
 */
int null_view_shows(const char* volume);

#endif // DARLING_NULL_VIEW_H
