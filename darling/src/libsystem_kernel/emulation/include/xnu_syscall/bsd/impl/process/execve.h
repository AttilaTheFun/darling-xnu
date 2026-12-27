#ifndef LINUX_EXECVE_H
#define LINUX_EXECVE_H

long sys_execve(const char* fname, const char** argvp, const char** envp);

// The same, with the signals (Darwin's mask) that are at their default in the new program even if they are ignored now
long execve_with_signal_defaults(const char* fname, const char** argvp, const char** envp, unsigned int bsd_defaults);

#endif // LINUX_EXECVE_H
