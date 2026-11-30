use core::ffi::c_int;

#[cfg(target_arch = "bpf")]
mod bpf;
#[cfg(target_arch = "bpf")]
pub use bpf::*;

/// Returns true if `fd` is a valid index in a file descriptor table of
/// `max_fds` entries.
pub fn fd_in_table(fd: c_int, max_fds: u32) -> bool {
    fd >= 0 && (fd as u32) < max_fds
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_FDS: u32 = 64;

    #[test]
    fn fd_in_table_rejects_negative_fd() {
        assert!(!fd_in_table(-1, MAX_FDS));
        assert!(!fd_in_table(c_int::MIN, MAX_FDS));
    }

    #[test]
    fn fd_in_table_accepts_fds_below_max() {
        assert!(fd_in_table(0, MAX_FDS));
        assert!(fd_in_table(MAX_FDS as c_int - 1, MAX_FDS));
    }

    #[test]
    fn fd_in_table_rejects_max_fds() {
        assert!(!fd_in_table(MAX_FDS as c_int, MAX_FDS));
    }

    #[test]
    fn fd_in_table_rejects_fds_above_max() {
        assert!(!fd_in_table(MAX_FDS as c_int + 1, MAX_FDS));
        assert!(!fd_in_table(c_int::MAX, MAX_FDS));
    }

    #[test]
    fn fd_in_table_rejects_any_fd_in_empty_table() {
        assert!(!fd_in_table(0, 0));
    }
}
