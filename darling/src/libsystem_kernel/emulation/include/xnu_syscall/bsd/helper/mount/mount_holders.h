#ifndef DARLING_MOUNT_HOLDERS_H
#define DARLING_MOUNT_HOLDERS_H

/**
 * Linux calls a volume busy (EBUSY) for all that holds it, a call under way among the rest, if only a stat; XNU for an open
 * file, somebody's working directory or a program that runs from it, and for a volume mounted on it. This tells the two apart:
 * what is mounted there, and what each process that /proc shows has of it.
 *
 * @param host_path where the volume is mounted (a Linux path without links)
 * @retval `1` somebody holds it, `0` nobody does, or a negative Linux errno: it can't be told (`-EINVAL`: the volume isn't
 * mounted read-only, or elsewhere as well; `-EACCES`: `/proc` doesn't show this process all of another)
 */
int mount_is_held(const char* host_path);

/**
 * Unmounts a read-only volume that Linux calls busy, if nobody holds it (see above): it is gone at once for everybody who
 * comes after, however many keep asking about it, and calls under way end as they would have. Not for one that can be written
 * to: what a call under way has written has to be on it before it is said to be gone.
 *
 * @retval `0`, or a negative Linux errno: `-EBUSY` if somebody holds it. It is where it was, then
 */
int mount_take_off(const char* host_path);

/** The source of what is mounted on the volume for a moment, meanwhile. */
#define MOUNT_COVER "unmounting"

#endif // DARLING_MOUNT_HOLDERS_H
