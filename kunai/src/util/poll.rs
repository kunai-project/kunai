//! Waiting on several file descriptors with `poll(2)`.

use std::io;

use libc::c_int;

/// Timeout making [wait_readable] wait until a fd is readable.
pub const NO_TIMEOUT: c_int = -1;

/// Poll results meaning the fd can't be waited on anymore: poll reports them
/// even when not asked to, so waiting again would return at once.
const BROKEN_FD_EVENTS: libc::c_short = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;

/// Waits until one of `poll_fds` is readable or `timeout_ms` expires. An
/// interruption by a signal counts as a wake-up.
///
/// # Errors
///
/// Fails if poll fails or if one of `poll_fds` is hung up or in error.
pub fn wait_readable(poll_fds: &mut [libc::pollfd], timeout_ms: c_int) -> io::Result<()> {
    // SAFETY: the pointer and length come from the same live, exclusively
    // borrowed slice, which poll only writes `revents` into.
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

    if let Some(broken) = poll_fds
        .iter()
        .find(|poll_fd| poll_fd.revents & BROKEN_FD_EVENTS != 0)
    {
        return Err(io::Error::other(format!(
            "fd {} can't be polled anymore (revents={:#x})",
            broken.fd, broken.revents
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::eventfd::EventFd;
    use std::os::fd::{AsRawFd, RawFd};

    const SHORT_TIMEOUT_MS: c_int = 10;

    fn poll_fd(fd: RawFd) -> libc::pollfd {
        libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        }
    }

    #[test]
    fn returns_when_fd_is_readable() {
        let eventfd = EventFd::new().unwrap();
        eventfd.notify().unwrap();
        let mut poll_fds = [poll_fd(eventfd.as_raw_fd())];

        wait_readable(&mut poll_fds, NO_TIMEOUT).unwrap();

        assert_ne!(poll_fds[0].revents & libc::POLLIN, 0);
    }

    #[test]
    fn returns_after_timeout_when_nothing_is_readable() {
        let eventfd = EventFd::new().unwrap();
        let mut poll_fds = [poll_fd(eventfd.as_raw_fd())];

        wait_readable(&mut poll_fds, SHORT_TIMEOUT_MS).unwrap();

        assert_eq!(poll_fds[0].revents, 0);
    }

    // a hung up fd is reported on every poll, so waiting again would spin
    #[test]
    fn fails_when_fd_is_hung_up() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(writer);
        let mut poll_fds = [poll_fd(reader.as_raw_fd())];

        assert!(wait_readable(&mut poll_fds, NO_TIMEOUT).is_err());
    }
}
