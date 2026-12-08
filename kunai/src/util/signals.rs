//! Shutdown signals (SIGINT, SIGTERM) are blocked in every thread and read
//! through a signalfd, so that Kunai stops cleanly instead of being killed.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use libc::{SFD_CLOEXEC, SFD_NONBLOCK, SIG_BLOCK, SIG_UNBLOCK, SIGINT, SIGTERM, c_int};

fn shutdown_set() -> libc::sigset_t {
    let mut set: libc::sigset_t = unsafe { mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, SIGINT);
        libc::sigaddset(&mut set, SIGTERM);
    }
    set
}

fn change_mask(how: c_int) -> io::Result<()> {
    let set = shutdown_set();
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

/// Opens a non-blocking signalfd reading blocked shutdown signals.
pub fn shutdown_signalfd() -> io::Result<OwnedFd> {
    let set = shutdown_set();
    let fd = unsafe { libc::signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Consumes every pending shutdown signal and returns whether there was any.
pub fn take_shutdown_signals(signalfd: &OwnedFd) -> io::Result<bool> {
    let mut info: libc::signalfd_siginfo = unsafe { mem::zeroed() };
    let size = mem::size_of::<libc::signalfd_siginfo>();
    let mut has_signal = false;

    loop {
        let rc = unsafe {
            libc::read(
                signalfd.as_raw_fd(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    // a signal sent to a thread blocking it stays pending for that thread
    // only, so it cannot kill the test process
    fn raise_in_current_thread(sig: c_int) {
        let rc = unsafe { libc::pthread_kill(libc::pthread_self(), sig) };
        assert_eq!(rc, 0);
    }

    #[test]
    fn take_consumes_all_pending_signals() {
        thread::spawn(|| {
            block_shutdown_signals().unwrap();
            let signalfd = shutdown_signalfd().unwrap();
            assert!(!take_shutdown_signals(&signalfd).unwrap());

            raise_in_current_thread(SIGINT);
            raise_in_current_thread(SIGTERM);

            assert!(take_shutdown_signals(&signalfd).unwrap());
            assert!(!take_shutdown_signals(&signalfd).unwrap());
            // nothing left pending that would kill us once unblocked
            unblock_shutdown_signals().unwrap();
        })
        .join()
        .unwrap();
    }
}
