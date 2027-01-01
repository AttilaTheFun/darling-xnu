#include <darling/emulation/xnu_syscall/bsd/impl/misc/fileport_makefd.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/posix_spawn.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/dataless.h> // x86Sim

#include <stddef.h>
#include <stdint.h>
#include <sys/spawn.h>
#include <sys/fcntl.h>
#include <_libkernel_init.h>

#include <darling/emulation/xnu_syscall/bsd/impl/process/execve.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/dirent/getdirentries.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/exit.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup2.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setpgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigprocmask.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/fork.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/dirent/getdirentries.h>

#include <darlingserver/rpc.h>

#ifndef _POSIX_SPAWN_DISABLE_ASLR
#define _POSIX_SPAWN_DISABLE_ASLR 0x0100
#endif

#define LINUX_ADDR_NO_RANDOMIZE 0x40000

extern _libkernel_functions_t _libkernel_functions;

int darling_in_spawn_child = 0; // x86Sim: see foreign_hook.h

/*
 * x86Sim: port actions (posix_spawnattr_setspecialport_np, ..._set_registered_ports_np).
 * xpcproxy_sim hands a job its bootstrap port this way. Port names do not survive
 * fork(), but special ports are inherited, so for a real spawn the parent installs
 * the requested special ports on itself around the fork and then restores its own.
 * With POSIX_SPAWN_SETEXEC they are simply set on this task before exec.
 */
extern mach_port_t mach_task_self_;
extern kern_return_t task_get_special_port(mach_port_t task, int which, mach_port_t* port);
extern kern_return_t mach_ports_register(mach_port_t task, mach_port_t* ports, unsigned int count);
extern kern_return_t mach_port_deallocate(mach_port_t task, mach_port_t name);

#define SPAWN_SAVED_PORTS 8

// Layout of [xnu]/bsd/sys/spawn_internal.h
#define PSPA_SPECIAL 0
#define PSPA_EXCEPTION 1 // (juicebox: exception ports)
#define PSPA_AU_SESSION 2
#define PSPA_IMP_WATCHPORTS 3
#define PSPA_REGISTERED_PORTS 4

struct spawn_port_action
{
	int port_type;
	uint32_t mask;
	mach_port_t new_port;
	int behavior;
	int flavor;
	int which;
};

void x86sim_jetsam_spawned(int priority); // x86Sim: process/memorystatus.c

// x86Sim: posix_spawnattr_setdataless_iopolicy_np (simcompat): newer XNU keeps the policy in the attributes; this one's
// struct has no field for it, so it rides in the unused psa_reserved's upper half (policy + 1; 0 = not set). The child
// applies it (iopolicysys.c x86sim_dataless_spawned) before it execs.
#define X86SIM_PSA_DATALESS_SHIFT 32
int x86sim_spawnattr_set_dataless(void* psattrp, int policy)
{
	struct xnu__posix_spawnattr** pa = psattrp;
	if (pa == NULL || *pa == NULL || policy < 0 || policy > 2)
		return 22; // EINVAL
	(*pa)->psa_reserved = ((*pa)->psa_reserved & ~((uint64_t) 0xf << X86SIM_PSA_DATALESS_SHIFT))
		| ((uint64_t) (policy + 1) << X86SIM_PSA_DATALESS_SHIFT);
	return 0;
}

struct spawn_port_actions
{
	int pspa_alloc;
	int pspa_count;
	struct spawn_port_action pspa_actions[];
};

struct spawn_saved_port
{
	int which;
	mach_port_t port;
};

static struct spawn_port_actions* spawn_port_actions(const struct _posix_spawn_args_desc* desc)
{
	if (desc == NULL || desc->pactp == NULL || desc->port_actions_size < sizeof(struct spawn_port_actions))
		return NULL;
	return desc->pactp;
}

// Set the special ports (and with `registered`, the registered ports) on this task.
// With `saved`, remember the replaced special ports there; returns how many.
static int spawn_set_ports(struct spawn_port_actions* acts, bool registered, struct spawn_saved_port* saved)
{
	mach_port_t reg[3];
	unsigned int nreg = 0;
	int i, nsaved = 0;

	for (i = 0; i < acts->pspa_count; i++)
	{
		const struct spawn_port_action* act = &acts->pspa_actions[i];
		switch (act->port_type)
		{
			case PSPA_SPECIAL:
				if (saved != NULL)
				{
					if (nsaved == SPAWN_SAVED_PORTS)
						break;
					saved[nsaved].which = act->which;
					if (task_get_special_port(mach_task_self_, act->which, &saved[nsaved].port) != KERN_SUCCESS)
						saved[nsaved].port = MACH_PORT_NULL;
					nsaved++;
				}
				// like XNU's port actions, this accepts immovable rights (job bootstrap ports are)
				dserver_rpc_spawn_set_special_port(act->which, act->new_port);
				break;
			case PSPA_REGISTERED_PORTS:
				if (registered && nreg < 3)
					reg[nreg++] = act->new_port;
				break;
			case PSPA_EXCEPTION: // (juicebox: exception ports) spawn_set_exc_ports
				break;
			case PSPA_AU_SESSION:
				// the child's audit session: juicebox's applehost, which keeps the sessions, puts it there (audit_spawn)
				break;
			case PSPA_IMP_WATCHPORTS:
				// importance (priority) donation only; nothing to emulate
				break;
			default:
				__simple_printf("posix_spawn: port action %d not supported\n", act->port_type);
		}
	}
	if (nreg > 0)
		mach_ports_register(mach_task_self_, reg, nreg);
	return nsaved;
}

// (juicebox: exception ports) posix_spawnattr_setexceptionports_np: launchd gives each process the crash reporter's
// port this way (patch-crash.py). The parent sets them on itself around the fork, since the child inherits a task's
// exception ports, and puts back the ones it had; with `saved` NULL they are just set (POSIX_SPAWN_SETEXEC).
extern kern_return_t task_swap_exception_ports(mach_port_t task, unsigned int exception_mask, mach_port_t new_port,
	int new_behavior, int new_flavor, unsigned int* masks, unsigned int* masksCnt, mach_port_t* old_handlers,
	int* old_behaviors, int* old_flavors);
extern kern_return_t task_set_exception_ports(mach_port_t task, unsigned int exception_mask, mach_port_t new_port,
	int behavior, int new_flavor);

#define SPAWN_SAVED_EXC 32

struct spawn_saved_exc
{
	unsigned int mask;
	mach_port_t port;
	int behavior;
	int flavor;
};

static int spawn_set_exc_ports(struct spawn_port_actions* acts, struct spawn_saved_exc* saved)
{
	int i, nsaved = 0;
	for (i = 0; i < acts->pspa_count; i++)
	{
		const struct spawn_port_action* act = &acts->pspa_actions[i];
		if (act->port_type != PSPA_EXCEPTION)
			continue;
		if (saved == NULL)
		{
			task_set_exception_ports(mach_task_self_, act->mask, act->new_port, act->behavior, act->flavor);
			continue;
		}
		unsigned int masks[SPAWN_SAVED_EXC], n = SPAWN_SAVED_EXC - nsaved;
		mach_port_t ports[SPAWN_SAVED_EXC];
		int behaviors[SPAWN_SAVED_EXC], flavors[SPAWN_SAVED_EXC];
		if (n == 0 || task_swap_exception_ports(mach_task_self_, act->mask, act->new_port, act->behavior, act->flavor,
				masks, &n, ports, behaviors, flavors) != KERN_SUCCESS)
			continue;
		for (unsigned int j = 0; j < n && nsaved < SPAWN_SAVED_EXC; j++)
			saved[nsaved++] = (struct spawn_saved_exc) { masks[j], ports[j], behaviors[j], flavors[j] };
	}
	return nsaved;
}

static void spawn_restore_exc_ports(const struct spawn_saved_exc* saved, int nsaved)
{
	// in the order they were saved: a later action's entries are the earlier ones' replacements
	for (int i = nsaved - 1; i >= 0; i--)
	{
		task_set_exception_ports(mach_task_self_, saved[i].mask, saved[i].port, saved[i].behavior, saved[i].flavor);
		if (saved[i].port != MACH_PORT_NULL)
			mach_port_deallocate(mach_task_self_, saved[i].port);
	}
}

static void spawn_restore_ports(const struct spawn_saved_port* saved, int nsaved)
{
	int i;
	for (i = 0; i < nsaved; i++)
	{
		dserver_rpc_spawn_set_special_port(saved[i].which, saved[i].port);
		if (saved[i].port != MACH_PORT_NULL)
			mach_port_deallocate(mach_task_self_, saved[i].port);
	}
}

// posix_spawn_file_actions_add_fileportdup2_np: the child gets a descriptor from one of the parent's Mach ports (the
// simulator's `simctl spawn` hands on its caller's output this way). Port names don't survive fork, so the parent makes
// the descriptors before it, closed on exec, one per such action in `fds` (-1 for the others). 0, or a negative error.
static int spawn_open_fileports(const struct _posix_spawn_args_desc* desc, int* fds, int count)
{
	int i;
	for (i = 0; i < count; i++)
		fds[i] = -1;
	for (i = 0; i < count; i++)
	{
		const struct xnu__psfa_action* act = &desc->factp->psfa_act_acts[i];
		if (act->psfaa_type != XNU_PSFA_FILEPORT_DUP2)
			continue;
		int fd = sys_fileport_makefd(act->psfaa_fileport);
		if (fd < 0)
			return fd;
		fds[i] = fd;
	}
	return 0;
}

static void spawn_close_fileports(int* fds, int count)
{
	for (int i = 0; i < count; i++)
		if (fds[i] >= 0)
		{
			close_internal(fds[i]);
			fds[i] = -1;
		}
}

// Action `now` is about to replace or close descriptor `number`: a later action's descriptor with that number moves.
static int spawn_move_fileport(int* fds, int count, int now, int number)
{
	for (int i = now + 1; i < count; i++)
		if (fds[i] >= 0 && fds[i] == number)
		{
			int fd = sys_dup(number);
			if (fd < 0)
				return fd;
			sys_fcntl_nocancel(fd, F_SETFD, FD_CLOEXEC);
			fds[i] = fd;
		}
	return 0;
}

// responsibility_spawnattrs_setdisclaim: whoever answers for this process doesn't for the one it starts, which answers for
// itself (darlingserver keeps who does)
static bool spawn_gives_up(const struct _posix_spawn_args_desc* desc)
{
	const struct xnu__posix_spawn_mac_policy_extensions* said = desc ? desc->mac_extensions : NULL;
	if (said == NULL || desc->mac_extensions_size < sizeof(*said))
		return false;
	// (as many as there is room for in what was given)
	const uint64_t room = (desc->mac_extensions_size - sizeof(*said)) / sizeof(said->psmx_extensions[0]);
	for (int i = 0; i < said->psmx_count && (uint64_t) i < room; i++)
	{
		const struct { uint32_t version, size, give_up; }* what = said->psmx_extensions[i].data;
		if (strcmp(said->psmx_extensions[i].policyname, "Quarantine") == 0 && what != NULL && said->psmx_extensions[i].datalen >= sizeof(*what))
			return what->give_up != 0;
	}
	return false;
}

long sys_posix_spawn(int* pid, const char* path, const struct _posix_spawn_args_desc* desc,
		char** argvp, char** envp)
{
	int ret, my_pid;
	int pipe[2] = { -1, -1 };
	struct spawn_port_actions* port_actions = spawn_port_actions(desc);
	struct spawn_saved_port saved_ports[SPAWN_SAVED_PORTS];
	int nsaved_ports = 0;
	struct spawn_saved_exc saved_exc[SPAWN_SAVED_EXC]; // (juicebox: exception ports)
	int nsaved_exc = 0;
	int nfileports = desc && desc->factp ? desc->factp->psfa_act_count : 0;
	int* fileports = __builtin_alloca((nfileports + 1) * sizeof(int));

	ret = spawn_open_fileports(desc, fileports, nfileports);
	if (ret < 0)
	{
		spawn_close_fileports(fileports, nfileports);
		return ret;
	}

	if (desc && desc->attrp && desc->attrp->psa_flags & POSIX_SPAWN_SETEXEC)
		goto no_fork;

	ret = LINUX_SYSCALL(__NR_pipe2, pipe, LINUX_O_CLOEXEC);
	if (ret < 0)
	{
		spawn_close_fileports(fileports, nfileports);
		return ret;
	}

	// we don't want to call user atfork callbacks, but we *do* want to call most
	// libsystem atfork callbacks to set up the environment for some of the calls we need
	// to make for the setup (e.g. dup2() file actions take libkqueue's locks, which only
	// the child callback resets)

	if (darling_libkernel_functions_present())
		_libkernel_functions->posix_spawn_prepare();

	if (port_actions != NULL)
	{
		nsaved_ports = spawn_set_ports(port_actions, false, saved_ports);
		nsaved_exc = spawn_set_exc_ports(port_actions, saved_exc); // (juicebox: exception ports)
	}

	if ((my_pid = sys_fork()) == 0)
	{
		darling_in_spawn_child = 1;
		// child
		// close the reading side
		close_internal(pipe[0]);

		if (darling_libkernel_functions_present())
			_libkernel_functions->posix_spawn_child();

		// x86Sim: this exec completes the spawn; darlingserver must not report it as NOTE_EXEC
		// (on macOS it happens before posix_spawn returns, so no one can observe it)
		dserver_rpc_spawn_exec();

no_fork:
		if (spawn_gives_up(desc))
			dserver_rpc_answer_for_itself();
		if (desc && desc->attrp)
		{
			// x86Sim (RAM 2): the jetsam band launchd gave the job (process/memorystatus.c, for jetsam.py)
			if (desc->attrp->psa_jetsam_flags & XNU_POSIX_SPAWN_JETSAM_SET)
				x86sim_jetsam_spawned(desc->attrp->psa_priority);
			// x86Sim: posix_spawnattr_setdataless_iopolicy_np's policy (helper/misc/dataless.c)
			if ((desc->attrp->psa_reserved >> X86SIM_PSA_DATALESS_SHIFT) & 0xf)
				x86sim_dataless_spawned((int) ((desc->attrp->psa_reserved >> X86SIM_PSA_DATALESS_SHIFT) & 0xf) - 1);
			if (desc->attrp->psa_flags & POSIX_SPAWN_RESETIDS)
			{
				sys_setgid(sys_getgid());
				sys_setuid(sys_getuid());
			}
			if (desc->attrp->psa_flags & POSIX_SPAWN_SETPGROUP)
			{
				ret = sys_setpgid(0, desc->attrp->psa_pgroup);
				if (ret != 0)
					goto fail;
			}
			if (desc->attrp->psa_flags & POSIX_SPAWN_SETSIGMASK)
			{
				ret = sys_sigprocmask(3 /* SIG_SETMASK */, &desc->attrp->psa_sigmask, NULL);
				if (ret != 0)
					goto fail;
			}
			if (desc->attrp->psa_flags & _POSIX_SPAWN_DISABLE_ASLR)
			{
				unsigned int pers = LINUX_SYSCALL(__NR_personality, 0xffffffff);
				if (!(pers & LINUX_ADDR_NO_RANDOMIZE))
				{
					pers |= LINUX_ADDR_NO_RANDOMIZE;
					LINUX_SYSCALL(__NR_personality, pers);
				}
			}
			if (desc->attrp->psa_flags & POSIX_SPAWN_START_SUSPENDED)
			{
				int status = dserver_rpc_stop_after_exec();
				if (status < 0) {
					__simple_printf("Failed to tell darlingserver to stop us after exec: %d", status);
					__simple_abort();
				}
			}

			if (desc->attrp->psa_flags & POSIX_SPAWN_CLOEXEC_DEFAULT) {
				// set O_CLOEXEC on everything
				int dir = sys_open_nocancel("/proc/self/fd", BSD_O_RDONLY, 0);
				char buf[4096];
				int len = 0;

				//__simple_kprintf("asked for cloexec default\n");

				if (dir < 0) {
					ret = dir;
					goto fail;
				}

				while ((len = LINUX_SYSCALL(__NR_getdents64, dir, buf, sizeof(buf))) > 0) {
					struct linux_dirent64* dirent = (struct linux_dirent64*)&buf[0];
					for (int i = 0; i < len; i += dirent->d_reclen, dirent = (struct linux_dirent64*)&buf[i]) {
						int fd = -1;

						//__simple_kprintf("dentry name: %s\n", dirent->d_name);
						if (dirent->d_name[0] == '.') {
							continue;
						}

						fd = __simple_atoi(dirent->d_name, NULL);

						// FIXME: pretty sure this should not be hardcoded
						if (fd == 1023) {
							// special commpage fd
							continue;
						}

						// Darling's own descriptors (the RPC socket and the
						// process lifetime pipe) are not the program's;
						// leave them as they are
						if (guard_table_check(fd, guard_flag_prevent_close)) {
							continue;
						}

						if (desc && desc->factp) {
							// if this FD is one that we're creating, don't set O_CLOEXEC on it
							for (size_t j = 0; j < desc->factp->psfa_act_count; j++) {
								const struct xnu__psfa_action* act = &desc->factp->psfa_act_acts[j];
								int maybe_fd = act->psfaa_filedes;

								switch (act->psfaa_type) {
									case XNU_PSFA_DUP2:
									case XNU_PSFA_FILEPORT_DUP2:
										maybe_fd = act->psfaa_dup2args.psfad_newfiledes;
										// fall through

									case XNU_PSFA_OPEN:
									case XNU_PSFA_INHERIT:
										if (fd == maybe_fd) {
											maybe_fd = -1;
										}
										break;

									default:
										break;
								}

								// maybe_fd was set to -1, indicating the descriptors matched
								if (maybe_fd == -1) {
									fd = -1;
									break;
								}
							}
						}

						// fd was set to -1, indicating we should skip it
						if (fd == -1) {
							continue;
						}

						//__simple_kprintf("setting cloexec on %d\n", fd);

						ret = sys_fcntl_nocancel(fd, F_GETFD, 0);
						if (ret < 0) {
							close_internal(dir);
							goto fail;
						}

						ret = sys_fcntl_nocancel(fd, F_SETFD, ret | FD_CLOEXEC);
						if (ret < 0) {
							close_internal(dir);
							goto fail;
						}
					}
				}

				close_internal(dir);

				if (len < 0) {
					ret = len;
					goto fail;
				}
			}

			// TODO: other attributes
		}
		if (desc && desc->factp)
		{
			int i;

			//__simple_kprintf("act count: %d\n", desc->factp->psfa_act_count);

			//sys_kill(sys_getpid(), SIGSTOP, 0);

			for (i = 0; i < desc->factp->psfa_act_count; i++)
			{
				const struct xnu__psfa_action* act;

				act = &desc->factp->psfa_act_acts[i];

				bool dup2s = act->psfaa_type == XNU_PSFA_DUP2 || act->psfaa_type == XNU_PSFA_FILEPORT_DUP2;

				// (a file port's name isn't a descriptor)
				if ((act->psfaa_type != XNU_PSFA_FILEPORT_DUP2 && act->psfaa_filedes == pipe[1])
					|| (dup2s && act->psfaa_dup2args.psfad_newfiledes == pipe[1]))
				{
					ret = sys_dup(pipe[1]);
					if (ret < 0)
						goto fail;

					close_internal(pipe[1]);
					pipe[1] = ret;
				}

				if (dup2s || act->psfaa_type == XNU_PSFA_OPEN || act->psfaa_type == XNU_PSFA_CLOSE)
				{
					ret = spawn_move_fileport(fileports, nfileports, i,
						dup2s ? act->psfaa_dup2args.psfad_newfiledes : act->psfaa_filedes);
					if (ret < 0)
						goto fail;
				}

				switch (act->psfaa_type)
				{
					case XNU_PSFA_FILEPORT_DUP2:
						ret = sys_dup2(fileports[i], act->psfaa_dup2args.psfad_newfiledes);
						if (ret < 0)
							goto fail;
						if (fileports[i] == act->psfaa_dup2args.psfad_newfiledes)
							sys_fcntl_nocancel(fileports[i], F_SETFD, 0); // (it already has the number: only kept)
						else
							close_internal(fileports[i]);
						fileports[i] = -1;
						break;

					case XNU_PSFA_CLOSE:
						//__simple_kprintf("closing %d\n", act->psfaa_filedes);
						ret = close_internal(act->psfaa_filedes);
						if (ret != 0)
							goto fail;
						break;

					case XNU_PSFA_DUP2:
						//__simple_kprintf("duping %d to %d\n", act->psfaa_filedes, act->psfaa_dup2args.psfad_newfiledes);
						ret = sys_dup2(act->psfaa_filedes, act->psfaa_dup2args.psfad_newfiledes);
						if (ret < 0)
							goto fail;
						if (act->psfaa_filedes == act->psfaa_dup2args.psfad_newfiledes)
						{
							// onto itself: the child keeps it (XNU clears its close-on-exec flag)
							ret = sys_fcntl_nocancel(act->psfaa_filedes, F_GETFD, 0);
							if (ret >= 0)
								sys_fcntl_nocancel(act->psfaa_filedes, F_SETFD, ret & ~FD_CLOEXEC);
						}
						break;

					case XNU_PSFA_OPEN:
					{
						//__simple_kprintf("opening %s to %d\n", act->psfaa_openargs.psfao_path, act->psfaa_filedes);
						ret = sys_open_nocancel(act->psfaa_openargs.psfao_path,
								act->psfaa_openargs.psfao_oflag, act->psfaa_openargs.psfao_mode);
						if (ret < 0)
							goto fail;

						if (ret != act->psfaa_filedes)
						{
							int fd = ret;
							ret = sys_dup2(ret, act->psfaa_filedes);

							if (ret < 0)
							{
								close_internal(fd);
								goto fail;
							}
						}
						break;
					}

					case XNU_PSFA_CHDIR: {
						//__simple_kprintf("chdiring to %s\n", act->psfaa_chdirargs.psfac_path);
						ret = sys_chdir(act->psfaa_chdirargs.psfac_path);
						if (ret < 0) {
							goto fail;
						}
					} break;

					case XNU_PSFA_FCHDIR: {
						//__simple_kprintf("fchdiring to %d\n", act->psfaa_filedes);
						ret = sys_fchdir(act->psfaa_filedes);
						if (ret < 0) {
							goto fail;
						}
					} break;

					// unset CLOEXEC on this fd
					case XNU_PSFA_INHERIT: {
						//__simple_kprintf("inheriting %d\n", act->psfaa_filedes);
						ret = sys_fcntl_nocancel(act->psfaa_filedes, F_GETFD, 0);
						if (ret < 0) {
							goto fail;
						}
						ret = sys_fcntl_nocancel(act->psfaa_filedes, F_SETFD, ret & ~FD_CLOEXEC);
						if (ret < 0) {
							goto fail;
						}
					} break;

					default:
						//__simple_kprintf("unknown PSFA type %d\n", act->psfaa_type);
						;
				}
			}

			//__simple_kprintf("act count (on finish): %d\n", desc->factp->psfa_act_count);
		}

		char binprefs[64];
		if (desc && desc->attrp && desc->attrp->psa_binprefs[0])
		{
			char** new_envp;
			int i, env_len = 0;
			static char* empty_envp[] = { NULL };

			if (envp == NULL)
				envp = empty_envp;

			while (envp[env_len])
				env_len++;
			env_len++; // terminating NULL

			// +1 for our new entry
			new_envp = (char**) __builtin_alloca((env_len + 1) * sizeof(char*));

			__simple_sprintf(binprefs, "__mldr_bprefs=%x,%x,%x,%x",
				desc->attrp->psa_binprefs[0],
				desc->attrp->psa_binprefs[1],
				desc->attrp->psa_binprefs[2],
				desc->attrp->psa_binprefs[3]);

			new_envp[0] = binprefs;
			for (i = 0; i < env_len; i++)
				new_envp[i+1] = envp[i];
			envp = new_envp;
		}

		if (port_actions != NULL && desc->attrp && (desc->attrp->psa_flags & POSIX_SPAWN_SETEXEC))
		{
			spawn_set_ports(port_actions, true, NULL);
			spawn_set_exc_ports(port_actions, NULL); // (juicebox: exception ports)
		}

		unsigned int signal_defaults = 0;
		if (desc && desc->attrp && (desc->attrp->psa_flags & POSIX_SPAWN_SETSIGDEF))
			signal_defaults = desc->attrp->psa_sigdefault;
		ret = execve_with_signal_defaults((char*) path, argvp, envp, signal_defaults);
fail:
		if (desc && desc->attrp && desc->attrp->psa_flags & POSIX_SPAWN_SETEXEC)
		{
			// no_fork case
			spawn_close_fileports(fileports, nfileports);
			ret = errno_linux_to_bsd(ret);
			return ret;
		}
		else
		{
			sys_write_nocancel(pipe[1], &ret, sizeof(ret));
			sys_exit(127);
			__builtin_unreachable();
		}
	}
	else
	{
		// parent
		int err;

		// close the writing side
		close_internal(pipe[1]);
		spawn_close_fileports(fileports, nfileports);

		if (nsaved_ports > 0)
			spawn_restore_ports(saved_ports, nsaved_ports);
		if (nsaved_exc > 0) // (juicebox: exception ports)
			spawn_restore_exc_ports(saved_exc, nsaved_exc);

		if (darling_libkernel_functions_present())
			_libkernel_functions->posix_spawn_parent();

		if (my_pid < 0)
		{
			ret = my_pid;
			goto out;
		}

		if (pid != NULL)
			*pid = my_pid;

		if (sys_read_nocancel(pipe[0], &ret, sizeof(ret)) != sizeof(ret))
			ret = 0;
		close_internal(pipe[0]);
	}

out:
	return ret;
}
