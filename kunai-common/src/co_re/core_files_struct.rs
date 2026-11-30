use core::ffi::c_int;

use aya_ebpf::helpers::bpf_probe_read_kernel;

use crate::utils::fd_in_table;

use super::bindings::{self, *};
use super::{CoRe, core_read_kernel, file, rust_shim_kernel_impl};

#[allow(non_camel_case_types)]
pub type fdtable = CoRe<bindings::fdtable>;

impl fdtable {
    rust_shim_kernel_impl!(fdtable, max_fds, u32);
    rust_shim_kernel_impl!(fdtable, fd, *mut *mut bindings::file);
}

#[allow(non_camel_case_types)]
pub type files_struct = CoRe<bindings::files_struct>;

impl files_struct {
    rust_shim_kernel_impl!(files_struct, fdt, fdtable);
    rust_shim_kernel_impl!(files_struct, fd_array, *mut *mut bindings::file);

    /// gets a file corresponding to a file descriptor. We lookup in fdtable
    /// as it always points to the good array containing fds.
    /// NB: fd_array is not reliable because it can be remapped.
    #[inline(always)]
    pub unsafe fn get_file(&self, fd: c_int) -> Option<file> {
        unsafe {
            if !fd_in_table(fd, core_read_kernel!(self, fdt, max_fds)?) {
                return None;
            }
            let fds = core_read_kernel!(self, fdt, fd)?;
            let ptr = bpf_probe_read_kernel(fds.add(fd as usize)).ok()?;
            Some(ptr.into())
        }
    }
}
