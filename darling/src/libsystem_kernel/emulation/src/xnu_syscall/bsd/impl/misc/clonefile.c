#include <darling/emulation/xnu_syscall/bsd/impl/misc/clonefile.h>

#include <sys/errno.h>
#include <sys/stat.h>
#include <sys/syslimits.h>
#include <sys/time.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <time.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkdirat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/futimes.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmod.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/unlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/dirent/getdirentries.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkfifoat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchownat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/symlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/flistxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fsetxattr.h>
#include <sys/dirent.h>
#include <stdlib.h>

// juicebox: a file's extended attributes go with it, as an APFS clone's do (the Finder's info, quarantine, a
// resource fork, the attributes Xcode and Bazel set). A file system that keeps none (ENOTSUP) has none to copy.
static long copy_xattrs(int from, int to) {
	long size = sys_flistxattr(from, NULL, 0, 0);
	if (size == -ENOTSUP || size == 0)
		return 0;
	if (size < 0)
		return size;
	char* names = malloc(size);
	if (!names)
		return -ENOMEM;
	long ret = 0;
	size = sys_flistxattr(from, names, size, 0);
	for (long at = 0; size > 0 && at < size && ret == 0; at += strlen(names + at) + 1) {
		const char* name = names + at;
		long length = sys_fgetxattr(from, name, NULL, 0, 0, 0);
		if (length < 0) {
			ret = length;
			break;
		}
		char* value = malloc(length ? length : 1);
		if (!value) {
			ret = -ENOMEM;
			break;
		}
		length = sys_fgetxattr(from, name, value, length, 0, 0);
		long set = length < 0 ? length : sys_fsetxattr(to, name, value, length, 0, 0);
		free(value);
		if (set < 0 && set != -ENOTSUP)
			ret = set;
	}
	if (size < 0)
		ret = size;
	free(names);
	return ret;
}

static long set_times(int fd, const struct stat* st) {
	struct bsd_timeval tv[2] = {
		{ .tv_sec = st->st_atimespec.tv_sec, .tv_usec = st->st_atimespec.tv_nsec / 1000 },
		{ .tv_sec = st->st_mtimespec.tv_sec, .tv_usec = st->st_mtimespec.tv_nsec / 1000 },
	};
	return sys_futimes(fd, tv);
}

// A partial copy goes again when a directory's clone fails part way, so that a failed clonefile leaves nothing, as
// APFS's does (best effort: what can't be removed stays).
static void remove_tree(int parent_fd, const char* name) {
	int fd = sys_openat_nocancel(parent_fd, name, BSD_O_RDONLY | BSD_O_DIRECTORY | BSD_O_NOFOLLOW | BSD_O_CLOEXEC, 0);
	if (fd < 0) {
		sys_unlinkat(parent_fd, name, 0);
		return;
	}
	char buf[8192];
	long base = 0, n;
	while ((n = sys_getdirentries64(fd, buf, sizeof(buf), &base)) > 0) {
		for (long at = 0; at < n;) {
			struct dirent* d = (struct dirent*) (buf + at);
			at += d->d_reclen;
			if (!strcmp(d->d_name, ".") || !strcmp(d->d_name, ".."))
				continue;
			if (d->d_type == DT_DIR || d->d_type == DT_UNKNOWN)
				remove_tree(fd, d->d_name); // (which unlinks what turns out not to be a directory)
			else
				sys_unlinkat(fd, d->d_name, 0);
		}
	}
	sys_close_nocancel(fd);
	sys_unlinkat(parent_fd, name, BSD_AT_REMOVEDIR);
}

static long clone_directory(int src_dir, const struct stat* st, int dest_parent, const char* dest_name, uint32_t flags);

// One entry of a directory being cloned: a file (fclonefileat), a directory (in turn), a symbolic link (the same
// target), a FIFO. Sockets and devices aren't copied: APFS clones files and directories, and a socket is no file to
// copy.
static long clone_entry(int src_dir, const char* name, int dest_dir, uint32_t flags, dev_t skip_dev, ino_t skip_ino) {
	struct stat st;
	long ret = sys_fstatat(src_dir, name, &st, BSD_AT_SYMLINK_NOFOLLOW);
	if (ret < 0)
		return ret;
	if (st.st_dev == skip_dev && st.st_ino == skip_ino)
		return 0; // the clone itself, made inside what it clones
	if (S_ISREG(st.st_mode)) {
		int fd = sys_openat_nocancel(src_dir, name, BSD_O_RDONLY | BSD_O_NOFOLLOW | BSD_O_CLOEXEC, 0);
		if (fd < 0)
			return fd;
		ret = sys_fclonefileat(fd, dest_dir, name, flags);
		sys_close_nocancel(fd);
		return ret;
	}
	if (S_ISDIR(st.st_mode)) {
		int fd = sys_openat_nocancel(src_dir, name, BSD_O_RDONLY | BSD_O_DIRECTORY | BSD_O_NOFOLLOW | BSD_O_CLOEXEC, 0);
		if (fd < 0)
			return fd;
		ret = clone_directory(fd, &st, dest_dir, name, flags);
		sys_close_nocancel(fd);
		return ret;
	}
	if (S_ISLNK(st.st_mode)) {
		char target[PATH_MAX + 1];
		long length = sys_readlinkat(src_dir, name, target, PATH_MAX);
		if (length < 0)
			return length;
		target[length] = 0;
		ret = sys_symlinkat(target, dest_dir, name);
		if (ret == 0 && !(flags & XNU_CLONE_NOOWNERCOPY))
			sys_fchownat(dest_dir, name, st.st_uid, st.st_gid, BSD_AT_SYMLINK_NOFOLLOW);
		return ret;
	}
	if (S_ISFIFO(st.st_mode))
		return sys_mkfifoat(dest_dir, name, st.st_mode & 07777);
	return 0;
}

// juicebox: APFS clones a directory whole, and Nimbus' CI repository cache clones its cache's directory for each
// runner: here a copy of the tree, each file as fclonefileat copies it (copy_file_range reflinks where the file
// system can), with each entry's owner, mode, times and extended attributes. An existing destination is EEXIST, as
// on a Mac. The directory's own mode and times are set last, once its entries are in (which change its time and
// may need a mode that lets them in).
static long clone_directory(int src_dir, const struct stat* st, int dest_parent, const char* dest_name, uint32_t flags) {
	if (!(flags & XNU_CLONE_NOOWNERCOPY)) {
		long uid = sys_geteuid();
		if (uid != 0 && uid != st->st_uid)
			return -EPERM;
	}
	long ret = sys_mkdirat(dest_parent, dest_name, 0700);
	if (ret < 0)
		return ret;
	int dest = sys_openat_nocancel(dest_parent, dest_name, BSD_O_RDONLY | BSD_O_DIRECTORY | BSD_O_NOFOLLOW | BSD_O_CLOEXEC, 0);
	if (dest < 0) {
		sys_unlinkat(dest_parent, dest_name, BSD_AT_REMOVEDIR);
		return dest;
	}
	struct stat dest_st;
	ret = sys_fstat(dest, &dest_st);

	char buf[8192];
	long base = 0, n = 0;
	while (ret == 0 && (n = sys_getdirentries64(src_dir, buf, sizeof(buf), &base)) > 0) {
		for (long at = 0; at < n && ret == 0;) {
			struct dirent* d = (struct dirent*) (buf + at);
			at += d->d_reclen;
			if (!strcmp(d->d_name, ".") || !strcmp(d->d_name, ".."))
				continue;
			ret = clone_entry(src_dir, d->d_name, dest, flags, dest_st.st_dev, dest_st.st_ino);
		}
	}
	if (ret == 0 && n < 0)
		ret = n;
	if (ret == 0)
		ret = copy_xattrs(src_dir, dest);
	if (ret == 0 && !(flags & XNU_CLONE_NOOWNERCOPY))
		ret = sys_fchown(dest, st->st_uid, st->st_gid);
	if (ret == 0)
		ret = sys_fchmod(dest, st->st_mode & 07777);
	if (ret == 0)
		ret = set_times(dest, st);
	if (ret == 0)
		stat_birth_copy(src_dir, dest);
	sys_close_nocancel(dest);
	if (ret < 0)
		remove_tree(dest_parent, dest_name);
	return ret;
}

// x86Sim: clonefileat as fclonefileat on the opened source: a copy (copy_file_range reflinks where the Linux file
// system can). Spotlight's index (CoreSpotlight, searchd) copies its shadow files with COPYFILE_CLONE_FORCE; with
// ENOSYS here every index file stayed empty and CSSearchableIndex failed (CSIndexErrorDomain -1000). juicebox: a
// directory is cloned whole (clone_directory).
long sys_clonefileat(int src_fd, const char* src_path, int dest_fd, const char* dest_path, uint32_t flags) {
	if (!src_path || !dest_path)
		return -EFAULT;
	int fd = sys_openat(src_fd, src_path, BSD_O_RDONLY | BSD_O_CLOEXEC | ((flags & XNU_CLONE_NOFOLLOW) ? BSD_O_NOFOLLOW : 0), 0);
	if (fd < 0)
		return (flags & XNU_CLONE_NOFOLLOW) && fd == -ELOOP ? -ENOTSUP : fd;
	struct stat st;
	long ret = sys_fstat(fd, &st);
	if (ret == 0 && S_ISDIR(st.st_mode))
		ret = clone_directory(fd, &st, dest_fd, dest_path, flags);
	else if (ret == 0)
		ret = sys_fclonefileat(fd, dest_fd, dest_path, flags);
	sys_close(fd);
	return ret;
}

long sys_fclonefileat(int src_fd, int dest_fd, const char* dest_path, uint32_t flags) {
// On arm64, struct stat already has 64-bit inodes and struct stat64 is not available
#if defined(__i386__) || defined(__aarch64__) || defined(__arm64__)
    struct stat st;
    long fstat_ret = sys_fstat(src_fd, &st);
#else
    struct stat64 st;
    long fstat_ret = sys_fstat64(src_fd, &st);
#endif

    if (fstat_ret < 0) {
        return fstat_ret;
    }

    if (!S_ISREG(st.st_mode)) {
        return -EOPNOTSUPP;
    }

    if ((flags & XNU_CLONE_NOFOLLOW) && S_ISLNK(st.st_mode)) {
        return -ENOTSUP;
    }

    if (flags & XNU_CLONE_NOFOLLOW_ANY) {
#warning darling do not support XNU_CLONE_NOFOLLOW_ANY flag yet
    }

    if (flags & XNU_CLONE_ACL) {
#warning darling do not support XNU_CLONE_ACL flag yet
    }

    if (flags & XNU_CLONE_RESOLVE_BENEATH) {
#warning darling do not support XNU_CLONE_RESOLVE_BENEATH flag yet
    }

    int ret = 0;
    int real_dest_fd = -1;
    const char *filename = NULL;
    char *filename_owned = NULL;
    int dest_fd_owned = 0;

    if (dest_fd == BSD_AT_FDCWD) {
        dest_fd_owned = 1;
        if (!dest_path || dest_path[0] == '\0') {
            return -EINVAL;
        }

        char *path_buf = strdup(dest_path);

        if (!path_buf) {
            ret = -ENOMEM;
            goto out_close;
        }

        char *path = path_buf;

        if (path[0] == '/') {
            dest_fd = sys_open_nocancel("/", BSD_O_RDONLY | BSD_O_DIRECTORY | BSD_O_CLOEXEC, 0);

            if (dest_fd < 0) {
                ret = dest_fd;
                free(path_buf);
                goto out_close;
            }

            path++;
        } else {
            dest_fd = LINUX_AT_FDCWD;
        }

        char *token;
        int has_error = 0;

        while ((token = strsep(&path, "/")) != NULL) {
            if (*token == '\0') continue;

            int next_fd = sys_openat_nocancel(dest_fd, token, BSD_O_RDONLY | BSD_O_DIRECTORY | BSD_O_CLOEXEC, st.st_mode & 0777);

            if (next_fd >= 0) {
                if (dest_fd != LINUX_AT_FDCWD) sys_close_nocancel(dest_fd);

                dest_fd = next_fd;
                continue;
            }

            if (path == NULL) {
                if (*token == '\0') {
                    ret = -EINVAL;
                    free(path_buf);
                    goto out_close;
                }

                filename_owned = strdup(token);
                free(path_buf);

                if (!filename_owned) {
                    ret = -ENOMEM;
                    goto out_close;
                }

                filename = filename_owned;
                break;
            }

            if (next_fd < 0) {
                ret = next_fd;
                free(path_buf);
                goto out_close;
            }
        }

        if (!filename) {
            /* dest_path had no trailing component (e.g. "/" or "a/") */
            ret = -EISDIR;
            goto out_close;
        }
    } else {
        filename = dest_path;
    }

    real_dest_fd = sys_openat_nocancel(dest_fd, filename, BSD_O_CREAT | BSD_O_WRONLY | BSD_O_EXCL, 0644);

    if (real_dest_fd < 0) {
        ret = real_dest_fd;
        real_dest_fd = -1;
        goto out_close;
    }

    if (st.st_size > 0) {
        size_t remaining = (size_t)st.st_size;

        while (remaining > 0) {
            long copy_ret = LINUX_SYSCALL(__NR_copy_file_range, src_fd, NULL, real_dest_fd, NULL, remaining, 0);

            if (copy_ret < 0) {
                ret = errno_linux_to_bsd(copy_ret);
                goto out_close;
            }

            if (copy_ret == 0) {
                break;
            }

            size_t copied = (size_t)copy_ret;

            if (copied > remaining) {
                remaining = 0;
            } else {
                remaining -= copied;
            }
        }
    }

    if (!(flags & XNU_CLONE_NOOWNERCOPY)) {
        long current_uid = sys_geteuid();

        if (current_uid != 0 && current_uid != st.st_uid) {
            ret = -EPERM;
            goto out_close;
        }

        long chown_ret = sys_fchown(real_dest_fd, st.st_uid, st.st_gid);

        if (chown_ret < 0) {
            ret = chown_ret;
            goto out_close;
        }
    }

    long xattr_ret = copy_xattrs(src_fd, real_dest_fd);

    if (xattr_ret < 0) {
        ret = xattr_ret;
        goto out_close;
    }

    long chmod_ret = sys_fchmod(real_dest_fd, st.st_mode & 07777);

    if (chmod_ret < 0) {
        ret = chmod_ret;
        goto out_close;
    }

    // copy_file_range doesn't preserve timestamps, so we need to explicitly
    // set them to match the source file's atime and mtime (after the extended attributes, which may change them)
    struct timespec times[2];
    times[0] = st.st_atimespec;
    times[1] = st.st_mtimespec;
    struct bsd_timeval tv[2];
    tv[0] = (struct bsd_timeval){
        .tv_sec = times[0].tv_sec,
        .tv_usec = times[0].tv_nsec / 1000,
    };
    tv[1] = (struct bsd_timeval){
        .tv_sec = times[1].tv_sec,
        .tv_usec = times[1].tv_nsec / 1000,
    };
    long times_ret = sys_futimes(real_dest_fd, tv);

    if (times_ret < 0) {
        ret = times_ret;
        goto out_close;
    }
    stat_birth_copy(src_fd, real_dest_fd);

out_close:
    {
        if (real_dest_fd >= 0) {
            if (ret == 0) {
                long close_ret = sys_close_nocancel(real_dest_fd);

                if (close_ret < 0) {
                    ret = close_ret;
                }
            } else {
                long unlinkat_ret = sys_unlinkat(dest_fd, filename, 0);

                if (unlinkat_ret < 0) {
                    ret = unlinkat_ret;
                }
            }
        }

        if (dest_fd_owned && dest_fd >= 0) sys_close_nocancel(dest_fd);

        free(filename_owned);
    }

    return ret;
}
