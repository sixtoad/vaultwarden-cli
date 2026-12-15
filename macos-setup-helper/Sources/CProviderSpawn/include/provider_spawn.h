// Starts a provider binary as the provider account (design §7): fork, then in the
// child only async-signal-safe calls: dup2 of the three standard descriptors,
// closing every other descriptor, setgroups/setgid/setuid to the account (checked:
// root cannot be regained), chdir("/"), umask(077), execve with a fixed environment.
// No shell, no PATH lookup. Swift cannot fork, hence this small C target.
#ifndef VW_PROVIDER_SPAWN_H
#define VW_PROVIDER_SPAWN_H

#include <sys/types.h>

/// 0 and *pid on success; an errno value when fork failed. A child that cannot
/// drop privileges or exec exits 127 before running anything.
/// uid and gid 0 are refused. When the caller is not root, uid/gid must be its own
/// and groups are left as they are.
int vw_spawn_as(const char *path, char *const argv[], char *const envp[],
                uid_t uid, gid_t gid, const gid_t *groups, int group_count,
                int stdin_fd, int stdout_fd, int stderr_fd, pid_t *pid);

#endif
