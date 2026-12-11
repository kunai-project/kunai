/// Gives the heap memory freed so far back to the OS.
///
/// glibc keeps freed memory in its free lists, so large temporary
/// allocations would otherwise stay resident for the whole run. musl has
/// no `malloc_trim`, so this does nothing there.
pub fn release_free_memory() {
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim only works on the allocator's own state, under its lock
    unsafe {
        libc::malloc_trim(0);
    }
}
