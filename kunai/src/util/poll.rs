//! Waiting on several file descriptors with `poll(2)`.

use std::io;

use libc::c_int;

/// Timeout making [wait_readable] wait until a fd is readable.
pub const NO_TIMEOUT: c_int = -1;

/// Waits until one of `poll_fds` is readable or `timeout_ms` expires. An
/// interruption by a signal counts as a wake-up.
pub fn wait_readable(poll_fds: &mut [libc::pollfd], timeout_ms: c_int) -> io::Result<()> {
    let rc = unsafe {
        libc::poll(
            poll_fds.as_mut_ptr(),
            poll_fds.len() as libc::nfds_t,
            timeout_ms,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    Ok(())
}
