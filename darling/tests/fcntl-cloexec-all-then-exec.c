// Marking every descriptor close-on-exec, then exec'ing.
//
// Apple's sudo marks every descriptor from 3 up close-on-exec with
// fcntl(fd, F_SETFD, FD_CLOEXEC) before it execs the command. That loop also
// reached the emulation's own descriptors (the darlingserver socket and the
// process lifetime pipe), and the exec'd program died at once with "Bad
// system call". F_SETFD now leaves descriptors guarded against closing as
// they are.
//
// Build inside Darling or cross-compile against the SDK:
//   clang -o fcntl-cloexec-all-then-exec darling/tests/fcntl-cloexec-all-then-exec.c
// Exits 0 on success, non-zero on failure.

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char *argv[])
{
	if (argc > 1 && strcmp(argv[1], "child") == 0) {
		printf("PASS\n");
		return 0;
	}

	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}
	if (pid == 0) {
		for (int fd = 3; fd < 256; fd++)
			fcntl(fd, F_SETFD, FD_CLOEXEC);
		execl(argv[0], argv[0], "child", (char *)NULL);
		perror("execl");
		_exit(2);
	}

	int status;
	if (waitpid(pid, &status, 0) != pid) {
		perror("waitpid");
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		if (WIFSIGNALED(status))
			fprintf(stderr, "FAIL: exec'd program died of signal %d\n", WTERMSIG(status));
		else
			fprintf(stderr, "FAIL: exec'd program exited with %d\n", WEXITSTATUS(status));
		return 1;
	}
	return 0;
}
