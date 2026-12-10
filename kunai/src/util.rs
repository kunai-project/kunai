use core::mem::{MaybeUninit, size_of};
use ip_network::IpNetwork;
use libc::{CLOCK_MONOTONIC, clock_gettime, rlimit, timespec};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::{
    fs,
    io::{self, Write},
    net::IpAddr,
    os::fd::AsRawFd,
    sync::OnceLock,
};
use thiserror::Error;

pub const NS_PER_SEC: u64 = 1_000_000_000;

pub mod account;
pub mod bpf;
pub mod elf;
pub mod eventfd;
pub mod memory;
pub mod namespace;
pub mod poll;
pub mod serde;
pub mod signals;
pub mod uname;
pub mod uptime;

#[allow(non_camel_case_types)]
#[cfg(target_env = "musl")]
type rlimit_resource_t = i32;

#[allow(non_camel_case_types)]
#[cfg(not(target_env = "musl"))]
type rlimit_resource_t = u32;

#[inline]
pub fn is_public_ip(ip: IpAddr) -> bool {
    let ip_network: IpNetwork = ip.into();

    match ip_network {
        IpNetwork::V4(v4) => v4.is_global(),
        IpNetwork::V6(v6) => v6.is_global(),
    }
}

/// Function getting time since boot expressed in nanoseconds. Does not include
/// suspended time. Uses `CLOCK_MONOTONIC`, the same clock domain as eBPF's
/// `bpf_ktime_get_ns()`, so values returned here are directly comparable
/// with timestamps captured on the kernel side.
pub fn ktime_get_ns() -> Result<u64, io::Error> {
    let mut ts: timespec = unsafe { std::mem::zeroed() };

    // Call clock_gettime with CLOCK_MONOTONIC
    let result = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };

    if result == 0 {
        // Convert seconds and nanoseconds to total nanoseconds
        Ok((ts.tv_sec as u64 * NS_PER_SEC).wrapping_add(ts.tv_nsec as u64))
    } else {
        Err(io::Error::last_os_error())
    }
}

fn sysconf<T: From<i64>>(var: libc::c_int) -> Result<T, io::Error> {
    let v = unsafe { libc::sysconf(var) };
    if v == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(v.into())
}

/// Returns `CLK_TCK`, guaranteed to be in `1..=NS_PER_SEC` so callers can
/// divide by it and by `NS_PER_SEC / CLK_TCK`.
pub fn get_clk_tck() -> Result<u64, io::Error> {
    let clk_tck: i64 = sysconf(libc::_SC_CLK_TCK)?;
    if clk_tck <= 0 || clk_tck as u64 > NS_PER_SEC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid CLK_TCK={clk_tck}"),
        ));
    }
    Ok(clk_tck as u64)
}

#[inline]
pub fn page_size() -> Result<i64, io::Error> {
    sysconf(libc::_SC_PAGESIZE)
}

#[inline]
pub fn page_shift() -> Result<u64, io::Error> {
    let page_size = page_size()?;
    let mut page_shift = 0u64;

    while (1 << page_shift) < page_size {
        page_shift += 1
    }
    Ok(page_shift)
}

#[derive(Debug, Error)]
pub enum RandError {
    #[error("getrandom call failure")]
    CallFailure,
    #[error("getrandom partially randomized")]
    PartiallyRandomized,
}

pub fn get_current_uid() -> libc::uid_t {
    unsafe { libc::getuid() }
}

/// Kernel overflow uid and gid: what an id without mapping reads as from
/// inside a user namespace. Read once, they are tunable through sysctl.
pub fn overflow_ids() -> (u32, u32) {
    static IDS: OnceLock<(u32, u32)> = OnceLock::new();
    *IDS.get_or_init(|| {
        let read = |name: &str| {
            fs::read_to_string(format!("/proc/sys/kernel/{name}"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                // kernel default
                .unwrap_or(65534)
        };
        (read("overflowuid"), read("overflowgid"))
    })
}

pub fn getrandom<T: Sized>() -> Result<T, RandError> {
    let mut t = MaybeUninit::<T>::uninit();
    let buflen = size_of::<T>();
    let rc = unsafe { libc::getrandom(t.as_mut_ptr() as *mut _, buflen, 0) };
    if rc == -1 {
        return Err(RandError::CallFailure);
    }
    if rc as usize != buflen {
        return Err(RandError::PartiallyRandomized);
    }
    Ok(unsafe { t.assume_init() })
}

/// Signals a single process. Nonpositive `pid` values, which `kill(2)` treats
/// as process groups or every reachable process, are rejected with
/// [`io::ErrorKind::InvalidInput`].
pub fn kill(pid: i32, sig: i32) -> Result<(), io::Error> {
    if pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to signal nonpositive pid={pid}"),
        ));
    }

    if unsafe { libc::kill(pid, sig) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Signals process `tgid` only if its leader started at `leader_start_time_ns`
/// (`CLOCK_BOOTTIME`), so a PID reused by another process is never signalled.
/// The start time is compared at `/proc/<tgid>/stat` tick precision.
pub fn kill_process(tgid: i32, leader_start_time_ns: u64, sig: i32) -> Result<(), io::Error> {
    if tgid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to signal nonpositive pid={tgid}"),
        ));
    }

    // opened before the identity check so that a match pins the checked process
    let pidfd = namespace::pidfd_open(tgid, 0)?;

    let start_ticks = procfs::process::Process::new(tgid)
        .and_then(|p| p.stat())
        .map_err(io::Error::other)?
        .starttime;
    let ns_per_tick = NS_PER_SEC / get_clk_tck()?;
    if start_ticks != leader_start_time_ns / ns_per_tick {
        return Err(io::Error::other(format!(
            "pid={tgid} belongs to another process"
        )));
    }

    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn tgkill(tgid: i32, tid: i32, sig: i32) -> Result<(), io::Error> {
    if unsafe { libc::syscall(libc::SYS_tgkill, tgid, tid, sig) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn getrlimit(resource: rlimit_resource_t) -> Result<rlimit, io::Error> {
    let mut rlim: rlimit = rlimit {
        rlim_cur: 0, // Set the soft limit to 0 initially
        rlim_max: 0, // Set the hard limit to 0 initially
    };

    // Get the current limit
    if unsafe { libc::getrlimit(resource, &mut rlim) } != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(rlim)
}

pub fn setrlimit(resource: rlimit_resource_t, rlimit: rlimit) -> Result<(), io::Error> {
    // Set the new limit
    if unsafe { libc::setrlimit(resource, &rlimit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[inline]
pub fn md5_data<T: AsRef<[u8]>>(data: T) -> String {
    let mut h = Md5::new();
    h.update(data.as_ref());
    hex::encode(h.finalize())
}

#[inline]
pub fn sha1_data<T: AsRef<[u8]>>(data: T) -> String {
    let mut h = Sha1::new();
    h.update(data.as_ref());
    hex::encode(h.finalize())
}

#[inline]
pub fn sha256_data<T: AsRef<[u8]>>(data: T) -> String {
    let mut h = Sha256::new();
    h.update(data.as_ref());
    hex::encode(h.finalize())
}

#[inline]
pub fn sha512_data<T: AsRef<[u8]>>(data: T) -> String {
    let mut h = Sha512::new();
    h.update(data.as_ref());
    hex::encode(h.finalize())
}

#[inline]
pub fn is_bpf_lsm_enabled() -> Result<bool, io::Error> {
    Ok(fs::read_to_string("/sys/kernel/security/lsm")?
        .split(',')
        .any(|s| s == "bpf"))
}

pub fn ask_yes_no(question: &str, def: bool) -> Result<bool, io::Error> {
    let mut input = String::new();

    let yn = if def { "[Y/n]" } else { "[y/N]" };
    print!("{question} {yn}: ");
    io::stdout().flush()?;
    io::stdin().read_line(&mut input)?;

    if input.trim().eq_ignore_ascii_case("y") || input.trim().eq_ignore_ascii_case("yes") {
        return Ok(true);
    }

    Ok(def)
}

#[cfg(test)]
mod test {
    use crate::util::*;

    #[test]
    fn test_page_size() {
        println!("PAGE_SIZE: {}", page_size().unwrap());
        println!("PAGE_SHIFT: {}", page_shift().unwrap());
    }

    #[test]
    fn kill_rejects_nonpositive_pid() {
        // signal 0 only checks permissions, so these calls never signal anything
        for pid in [0, -1] {
            let err = kill(pid, 0).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "pid={pid}");
        }
    }

    #[test]
    fn kill_process_rejects_nonpositive_tgid() {
        for tgid in [0, -1] {
            let err = kill_process(tgid, 0, 0).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "tgid={tgid}");
        }
    }

    #[test]
    fn kill_process_fails_on_missing_process() {
        // above the kernel's PID_MAX_LIMIT, so no process can have it
        assert!(kill_process(i32::MAX, 0, 0).is_err());
    }
}
