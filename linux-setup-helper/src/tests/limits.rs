//! The caller's resource limits.

/// They are the whole process's, so this runs in a child of its own: this test again, with
/// the limits a caller could pass through pkexec.
#[test]
fn the_callers_limits_do_not_reach_a_run() {
    const CHILD: &str = "VW_HELPER_TEST_LIMITS";
    let get = |resource| {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a live local value.
        assert_eq!(unsafe { libc::getrlimit(resource, &raw mut limit) }, 0);
        limit
    };
    if std::env::var_os(CHILD).is_some() {
        let hard = get(libc::RLIMIT_FSIZE).rlim_max;
        let small = libc::rlimit {
            rlim_cur: 16,
            rlim_max: hard,
        };
        // SAFETY: as above; the process runs only this test.
        unsafe {
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &raw const small), 0);
        }
        crate::limits::reset();
        assert_eq!(get(libc::RLIMIT_FSIZE).rlim_cur, hard);
        assert_eq!(get(libc::RLIMIT_CORE).rlim_cur, 0);
        assert_eq!(get(libc::RLIMIT_NOFILE).rlim_cur, 1024);
        // SAFETY: as above; `now` is written by the call before it is read.
        unsafe {
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
            crate::limits::reset_child_signal();
            let mut now: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGCHLD, std::ptr::null(), &raw mut now);
            assert_eq!(now.sa_sigaction, libc::SIG_DFL);
        }
        return;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::limits::the_callers_limits_do_not_reach_a_run",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&child.stdout).into_owned();
    assert!(
        child.status.success() && text.contains("1 passed"),
        "{text}"
    );
}
