use aya_ebpf::programs::RetProbeContext;

use super::*;

/// this probe is hit when frozen tasks are thawed, at the end of every
/// suspend (s2idle included) and hibernation, it is a way to create a trigger
/// for program reload as kretprobes can run out of instances while tasks
/// are frozen
/// https://bugzilla.kernel.org/show_bug.cgi?id=218775
///
/// match-proto:v5.0:kernel/power/process.c:void thaw_processes(void)
/// match-proto:latest:kernel/power/process.c:void thaw_processes(void)
#[kretprobe(function = "thaw_processes")]
pub fn exit_thaw_processes(ctx: RetProbeContext) -> u32 {
    match unsafe { try_thaw_processes(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    }
}

unsafe fn try_thaw_processes(ctx: &RetProbeContext) -> ProbeResult<()> {
    unsafe {
        let evt = alloc::alloc_zero::<ThawProcessesEvent>()?;

        evt.init_from_current_task(Type::ThawProcesses)?;

        pipe_event(ctx, evt);
        Ok(())
    }
}
