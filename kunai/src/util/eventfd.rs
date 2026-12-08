//! Non-blocking eventfd, used by one thread to wake up another one waiting
//! in `poll`.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use libc::{EFD_CLOEXEC, EFD_NONBLOCK};

#[derive(Debug)]
pub struct EventFd(OwnedFd);

impl EventFd {
    pub fn new() -> io::Result<Self> {
        // SAFETY: eventfd takes no pointer.
        let fd = unsafe { libc::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a valid fd just opened and owned by nobody else.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Returns a second handle on the same eventfd, e.g. for another thread.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self(self.0.try_clone()?))
    }

    /// Makes the eventfd readable until [EventFd::take] is called.
    pub fn notify(&self) -> io::Result<()> {
        let one: u64 = 1;
        // SAFETY: the kernel reads exactly size_of::<u64>() bytes from `one`.
        let rc = unsafe {
            libc::write(
                self.0.as_raw_fd(),
                (&one as *const u64).cast(),
                mem::size_of::<u64>(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Resets the eventfd and returns whether it had been notified.
    pub fn take(&self) -> io::Result<bool> {
        let mut count: u64 = 0;
        // SAFETY: the kernel writes at most size_of::<u64>() bytes to `count`.
        let rc = unsafe {
            libc::read(
                self.0.as_raw_fd(),
                (&mut count as *mut u64).cast(),
                mem::size_of::<u64>(),
            )
        };
        if rc >= 0 {
            return Ok(true);
        }

        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Ok(false);
        }
        Err(err)
    }
}

impl AsRawFd for EventFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_taken_once_per_notification() {
        let eventfd = EventFd::new().unwrap();
        assert!(!eventfd.take().unwrap());

        eventfd.notify().unwrap();
        eventfd.notify().unwrap();

        assert!(eventfd.take().unwrap());
        assert!(!eventfd.take().unwrap());
    }

    #[test]
    fn clone_shares_notifications() {
        let eventfd = EventFd::new().unwrap();
        let clone = eventfd.try_clone().unwrap();

        clone.notify().unwrap();

        assert!(eventfd.take().unwrap());
        assert!(!clone.take().unwrap());
    }
}
