//! Shutdown signals (SIGINT, SIGTERM) are blocked in every thread and read
//! through a signalfd, so that Kunai stops cleanly instead of being killed.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use libc::{SFD_CLOEXEC, SFD_NONBLOCK, SIG_BLOCK, SIG_UNBLOCK, SIGINT, SIGTERM, c_int};

fn shutdown_set() -> libc::sigset_t {
    // SAFETY: sigset_t is plain integers, so all zeros is a valid value.
    let mut set: libc::sigset_t = unsafe { mem::zeroed() };
    // SAFETY: `set` is a valid, exclusively borrowed sigset_t.
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, SIGINT);
        libc::sigaddset(&mut set, SIGTERM);
    }
    set
}

fn change_mask(how: c_int) -> io::Result<()> {
    let set = shutdown_set();
    // SAFETY: `set` is a valid sigset_t and a null old set is allowed.
    let rc = unsafe { libc::pthread_sigmask(how, &set, ptr::null_mut()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    Ok(())
}

/// Blocks shutdown signals in the calling thread and in the threads it
/// spawns afterwards.
pub fn block_shutdown_signals() -> io::Result<()> {
    change_mask(SIG_BLOCK)
}

/// Unblocks shutdown signals in the calling thread only. A shutdown signal
/// received afterwards kills the process.
pub fn unblock_shutdown_signals() -> io::Result<()> {
    change_mask(SIG_UNBLOCK)
}

/// Non-blocking signalfd reading blocked shutdown signals.
#[derive(Debug)]
pub struct SignalFd(OwnedFd);

impl SignalFd {
    pub fn new() -> io::Result<Self> {
        let set = shutdown_set();
        // SAFETY: `set` is a valid sigset_t, -1 asks for a new fd.
        let fd = unsafe { libc::signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a valid fd just opened and owned by nobody else.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Consumes every pending shutdown signal and returns whether there was any.
    pub fn take(&self) -> io::Result<bool> {
        // SAFETY: signalfd_siginfo is plain integers, so all zeros is valid.
        let mut info: libc::signalfd_siginfo = unsafe { mem::zeroed() };
        let size = mem::size_of::<libc::signalfd_siginfo>();
        let mut has_signal = false;

        loop {
            // SAFETY: the kernel writes at most `size` bytes to `info`.
            let rc = unsafe {
                libc::read(
                    self.0.as_raw_fd(),
                    (&mut info as *mut libc::signalfd_siginfo).cast(),
                    size,
                )
            };
            if rc >= 0 {
                has_signal = true;
                continue;
            }

            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => return Ok(has_signal),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(err),
            }
        }
    }
}

impl AsRawFd for SignalFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    // a signal sent to a thread blocking it stays pending for that thread
    // only, so it cannot kill the test process
    fn raise_in_current_thread(sig: c_int) {
        // SAFETY: pthread_self is always a live thread.
        let rc = unsafe { libc::pthread_kill(libc::pthread_self(), sig) };
        assert_eq!(rc, 0);
    }

    #[test]
    fn take_consumes_all_pending_signals() {
        thread::spawn(|| {
            block_shutdown_signals().unwrap();
            let signalfd = SignalFd::new().unwrap();
            assert!(!signalfd.take().unwrap());

            raise_in_current_thread(SIGINT);
            raise_in_current_thread(SIGTERM);

            assert!(signalfd.take().unwrap());
            assert!(!signalfd.take().unwrap());
            // nothing left pending that would kill us once unblocked
            unblock_shutdown_signals().unwrap();
        })
        .join()
        .unwrap();
    }
}
