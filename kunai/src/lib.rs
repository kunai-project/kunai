#![deny(unused_imports)]

use aya::{Btf, Ebpf, EbpfLoader, VerifierLogLevel, include_bytes_aligned, programs::ProgramError};
use compat::Programs;
use config::Config;
use kunai_common::{config::BpfConfig, kernel, version::KernelVersion};
use log::{debug, error, info, warn};
use util::{page_shift, page_size};

use crate::kallsyms::KernelSymbols;

pub mod cache;
pub mod compat;
pub mod config;
pub mod containers;
pub mod events;
pub mod info;
pub mod ioc;
pub mod kallsyms;
pub mod tcp_dns;
pub mod tcp_stream;
pub mod util;
pub mod yara;

/// Holds the binary data of all the eBPF programs
const BPF_ELF: &[u8] = {
    let d = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/kunai-ebpf"));
    d
};

/// Function managing probe priorities and compatibilities with kernels
///
/// # Panic
///
/// If a given probe name is not found
#[allow(unused_variables)]
fn configure_probes(
    conf: &Config,
    symbols: &KernelSymbols,
    programs: &mut Programs,
    target: KernelVersion,
) {
    // LSM probes are available only since 5.7
    // We disable them if we're not running in harden mode
    programs
        .expect_mut("lsm_task_kill")
        .min_kernel(kernel!(5, 7))
        .prio(0)
        .disable_if(!conf.harden);

    programs
        .expect_mut("lsm_ptrace_access_check")
        .min_kernel(kernel!(5, 7))
        .prio(0)
        .disable_if(!conf.harden);

    // Other probes
    programs.expect_mut("execve_security_bprm_check").prio(1);

    programs.expect_mut("execve_exit_bprm_execve").prio(20);
    programs.expect_mut("sys_exit_execve").prio(20);

    // bprm_execve does not exists before 5.9
    programs
        .expect_mut("execve_exit_bprm_execve")
        .min_kernel(kernel!(5, 9));

    programs
        .expect_mut("sys_exit_execve")
        .max_kernel(kernel!(5, 9));

    // bpf probes
    programs.expect_mut("entry_security_bpf_prog").prio(90);
    programs.expect_mut("exit_bpf_prog_load").prio(100);

    // mmap probe
    programs.expect_mut("syscalls_sys_enter_mmap").prio(90);

    // io_uring probes
    programs
        .expect_mut("enter_io_submit_sqe")
        .min_kernel(kernel!(5, 1))
        .max_kernel(kernel!(5, 4));

    programs
        .expect_mut("io_uring_enter_io_issue_sqe")
        .min_kernel(kernel!(5, 5));

    // we need to hook another function to have all SQEs since v6.15: https://elixir.bootlin.com/linux/v6.15/source/io_uring/io_uring.c#L1779
    programs
        .expect_mut("io_uring_enter_io_poll_issue")
        .min_kernel(kernel!(6, 15));

    // syscore_resume may be missing if kernel is compiled without CONFIG_PM_SLEEP
    // see: https://github.com/kunai-project/kunai/issues/105
    if !symbols.contains_text_symbol("syscore_resume") {
        programs.expect_mut("exit_syscore_resume").disable();
        // A missing symbol may also mean the function was renamed, which would
        // silently disable the probe. It exists up to v7.2, so only warn on
        // newer kernels.
        if target > kernel!(7, 2) {
            warn!(
                "syscore_resume probe has been disabled: make sure your kernel has been built \
                 without CONFIG_PM_SLEEP"
            )
        }
    }

    // security_path_* hooks only exist if kernel is compiled with CONFIG_SECURITY_PATH
    if !symbols.contains_text_symbol("security_path_rename") {
        programs.expect_mut("fs_security_path_rename").disable();
        warn!(
            "file_rename events disabled: security_path_rename not found, kernel built without \
             CONFIG_SECURITY_PATH"
        );
    }

    if !symbols.contains_text_symbol("security_path_unlink") {
        programs.expect_mut("fs_security_path_unlink").disable();
        // vfs_unlink never emits an event without the path saved by security_path_unlink
        programs.expect_mut("fs_exit_vfs_unlink").disable();
        warn!(
            "file_unlink events disabled: security_path_unlink not found, kernel built without \
             CONFIG_SECURITY_PATH"
        );
    }
}

/// This function is responsible from loading eBPF code from a buffer
/// into the appropriate Aya structure. It does not load the eBPF code
/// into the kernel.
#[cfg_attr(target_arch = "aarch64", allow(unused_variables))]
pub fn prepare_bpf(
    kernel: KernelVersion,
    symbols: &KernelSymbols,
    conf: &Config,
    vll: VerifierLogLevel,
) -> anyhow::Result<Ebpf> {
    let page_size = page_size()? as u64;
    let page_shift = page_shift()?;

    let mut loader = EbpfLoader::new();
    loader
        .verifier_log_level(vll)
        .override_global("PAGE_SHIFT", &page_shift, true)
        .override_global("PAGE_SIZE", &page_size, true)
        .override_global("LINUX_KERNEL_VERSION", &kernel, true);

    let mut bpf = cfg_select! {
        target_arch = "x86_64" => {
            {
                let vmemmap_base =
                    symbols
                        .get_data_symbol_addr("vmemmap_base")
                        .unwrap_or_else(|| {
                            warn!("could not read vmemmap_base from kallsyms");
                            0
                        });

                let page_offset_base = symbols
                    .get_data_symbol_addr("page_offset_base")
                    .unwrap_or_else(|| {
                        warn!("could not read page_offset_base from kallsyms");
                        0
                    });

                debug!(
                    "page VA globals (x86_64): vmemmap_base={vmemmap_base:#x} \
                     page_offset_base={page_offset_base:#x}"
                );

                // these values are needed to access `page struct` data
                loader
                    .override_global("VMEMMAP_BASE_PTR", &vmemmap_base, true)
                    .override_global("PAGE_OFFSET_BASE_PTR", &page_offset_base, true);

                loader.load(BPF_ELF)?
            }
        }

        _ => loader.load(BPF_ELF)?,
    };

    BpfConfig::init_config_in_bpf(&mut bpf, conf.clone().try_into()?)
        .expect("failed to initialize bpf configuration");

    Ok(bpf)
}

/// Loads eBPF programs in the kernel and attach each program
/// to its attach point. This function acts as a generic eBPF
/// program loader.
pub fn load_and_attach_bpf<'a>(
    conf: &'a Config,
    symbols: &KernelSymbols,
    kernel: KernelVersion,
    bpf: &'a mut Ebpf,
) -> anyhow::Result<()> {
    // make possible probe selection in debug
    #[allow(unused_mut)]
    let mut en_probes: Vec<String> = vec![];
    #[cfg(debug_assertions)]
    if let Ok(enable) = std::env::var("PROBES") {
        enable.split(',').for_each(|s| en_probes.push(s.into()));
    }

    // We need to parse eBPF ELF to extract section names
    let mut programs = Programs::with_bpf(bpf).with_elf_info(BPF_ELF)?;
    let btf = Btf::from_sys_fs()?;

    configure_probes(conf, symbols, &mut programs, kernel);

    // generic program loader
    for (_, p) in programs.sorted_by_prio() {
        // filtering probes to enable (only available in debug)
        if !en_probes.is_empty() && en_probes.iter().filter(|e| p.name.contains(*e)).count() == 0 {
            continue;
        }

        // we force enabling of selected probes
        // debug probes are disabled by default
        if !en_probes.is_empty() {
            p.enable();
        }

        if !p.enable {
            warn!("{} probe has been disabled", p.name);
            continue;
        }

        if !p.is_compatible(&kernel) {
            warn!(
                "{} probe is not compatible with current kernel: min={} max={} current={}",
                p.name,
                p.compat.min(),
                p.compat.max(),
                kernel
            );
            continue;
        }

        info!(
            "loading: {} {:?} with priority={}",
            p.name,
            p.prog_type(),
            p.prio
        );

        p.load(&btf)?;

        // this handles the very specific case where /proc/kallsyms
        // is not available to check if syscore_resume is present
        // In such case attach will fail with a SyscallError and
        // a warning must be shown
        let r = p.attach();
        if p.has_attach_point("syscore_resume")
            && matches!(
                r,
                Err(crate::compat::Error::Program(ProgramError::SyscallError(_)))
            )
        {
            warn!(
                "syscore_resume probe has failed to load, make sure your kernel is compiled \
                 without CONFIG_PM_SLEEP"
            )
        }

        let _ = r.inspect_err(|e| {
            if let Some(a) = p.attach_point.as_ref() {
                error!(
                    "failed to attach probe={} to function={}: verify function exists in your \
                     kernel",
                    p.name, a
                )
            } else {
                error!("failed to attach probe={}", p.name)
            }

            debug!("error for attach failure: {e}");

            if !conf.force_load {
                panic!("failed to attach probe={}: {e}", p.name)
            }
        });
    }

    Ok(())
}
