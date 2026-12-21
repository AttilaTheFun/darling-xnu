#ifndef LINUX_GETRUSAGE_H
#define LINUX_GETRUSAGE_H

long sys_getrusage(int who, void* rusage);

// juicebox: a struct rusage's ru_maxrss is in kilobytes on Linux and in bytes on XNU; the layouts are otherwise the
// same on arm64 (two 16-byte timevals, then longs, ru_maxrss first)
static inline void rusage_maxrss_to_xnu(void* rusage)
{
	if (rusage)
		*(long*) ((char*) rusage + 32) *= 1024;
}

#endif // LINUX_GETRUSAGE_H
