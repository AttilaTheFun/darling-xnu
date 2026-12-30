#ifndef LINUX_GETGROUPS_H
#define LINUX_GETGROUPS_H

long __getgroups(unsigned int size, unsigned int* gidset);
long __setgroups(unsigned int size, const unsigned int* gidset);
// The effective group changed: the first of the groups is it
void __groups_follow(unsigned int old_gid, unsigned int gid);

long sys_getgroups(unsigned int size, int* gidset);

#endif // LINUX_GETGROUPS_H
