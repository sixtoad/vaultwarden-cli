#include "provider_spawn.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sys/stat.h>
#include <unistd.h>

static void child(const char *path, char *const argv[], char *const envp[], uid_t uid, gid_t gid,
                  const gid_t *groups, int group_count, int in, int out, int err, int limit) {
    // Move the three descriptors above 2 first, so dup2 never clobbers one we still need.
    int moved[3] = {in, out, err};
    for (int i = 0; i < 3; i++) {
        int copy = fcntl(moved[i], F_DUPFD, 3);
        if (copy < 0) _exit(127);
        moved[i] = copy;
    }
    for (int i = 0; i < 3; i++) {
        if (dup2(moved[i], i) < 0) _exit(127);
    }
    for (int fd = 3; fd < limit; fd++) close(fd);
    if (uid == 0 || gid == 0) _exit(127);  // the provider account is never root
    if (geteuid() == 0) {
        if (setgroups(group_count, groups) != 0) _exit(127);
        if (setgid(gid) != 0 || setuid(uid) != 0) _exit(127);
        if (setuid(0) == 0 || seteuid(0) == 0) _exit(127);
    }
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid) _exit(127);
    if (chdir("/") != 0) _exit(127);
    umask(077);
    execve(path, argv, envp);
    _exit(127);
}

int vw_spawn_as(const char *path, char *const argv[], char *const envp[],
                uid_t uid, gid_t gid, const gid_t *groups, int group_count,
                int stdin_fd, int stdout_fd, int stderr_fd, pid_t *pid) {
    // Everything the child needs is computed before fork: after it, in a threaded
    // parent, only async-signal-safe calls are allowed.
    int limit = (int)sysconf(_SC_OPEN_MAX);
    if (limit < 0 || limit > 65536) limit = 65536;
    pid_t forked = fork();
    if (forked < 0) return errno;
    if (forked == 0) child(path, argv, envp, uid, gid, groups, group_count, stdin_fd, stdout_fd, stderr_fd, limit);
    *pid = forked;
    return 0;
}
