//! The client secret's only way out (§8 step 6): one line written into the
//! write end of the pipe whose read end the platform hands to the helper. The
//! descriptor is consumed (closed) whatever the outcome.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeError {
    Descriptor,
    Write,
}

/// Writes `secret` and a newline to `fd`, then closes it. The provider reads one
/// line on its non-terminal stdin path (at most 4096 bytes).
#[cfg(unix)]
pub fn write_line(fd: i32, secret: &[u8]) -> Result<(), PipeError> {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    if fd < 0 {
        return Err(PipeError::Descriptor);
    }
    // SAFETY: the platform hands over a pipe's write end that it no longer uses;
    // this File owns and closes it.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(secret.len() + 1));
    line.extend_from_slice(secret);
    line.push(b'\n');
    file.write_all(&line).map_err(|_error| PipeError::Write)
}

#[cfg(not(unix))]
pub fn write_line(_fd: i32, _secret: &[u8]) -> Result<(), PipeError> {
    Err(PipeError::Descriptor)
}

/// Closes `fd` without writing (a refused hand-over).
#[cfg(unix)]
pub fn close(fd: i32) {
    if fd >= 0 {
        // SAFETY: the descriptor was handed over to this module to consume.
        unsafe { libc::close(fd) };
    }
}

#[cfg(not(unix))]
pub fn close(_fd: i32) {}
