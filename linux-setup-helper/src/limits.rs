//! What a caller passes on. Resource limits: pkexec and sudo pass the caller's on, and a file size, process or CPU
//! time limit could stop a run half way.

use std::io::Error;

// The type of a resource number differs between C libraries.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type Resource = libc::__rlimit_resource_t;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type Resource = libc::c_int;

const STACK: libc::rlim_t = 8 * 1024 * 1024;
const FILES: libc::rlim_t = 1024;

/// A caller that ignores SIGCHLD passes that on, too: the kernel would then reap the tools
/// itself and waiting for one would fail.
pub fn reset_child_signal() {
    // SAFETY: plain system call; no handler function is installed.
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
}

/// Fixed limits for this process and the tools it runs. Best effort: raising a hard limit
/// needs `CAP_SYS_RESOURCE`, which root lacks in some containers; there the soft limit
/// goes up to the hard one.
pub fn reset() {
    for (resource, soft) in [
        (libc::RLIMIT_FSIZE, libc::RLIM_INFINITY),
        (libc::RLIMIT_CPU, libc::RLIM_INFINITY),
        (libc::RLIMIT_DATA, libc::RLIM_INFINITY),
        (libc::RLIMIT_AS, libc::RLIM_INFINITY),
        (libc::RLIMIT_NPROC, libc::RLIM_INFINITY),
        (libc::RLIMIT_STACK, STACK),
        (libc::RLIMIT_NOFILE, FILES),
        (libc::RLIMIT_CORE, 0),
    ] {
        drop(raise(resource, soft));
    }
}

fn raise(resource: Resource, soft: libc::rlim_t) -> Result<(), Error> {
    // SAFETY: `limit` is a live local value for both calls.
    let set = |limit: &libc::rlimit| match unsafe { libc::setrlimit(resource, limit) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    };
    let mut now = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: as above.
    if unsafe { libc::getrlimit(resource, &raw mut now) } != 0 {
        return Err(Error::last_os_error());
    }
    set(&libc::rlimit {
        rlim_cur: soft,
        rlim_max: now.rlim_max.max(soft),
    })
    .or_else(|_| {
        set(&libc::rlimit {
            rlim_cur: soft.min(now.rlim_max),
            rlim_max: now.rlim_max,
        })
    })
}
