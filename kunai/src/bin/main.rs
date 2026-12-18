#![deny(unused_imports)]

use anyhow::{Context, anyhow};
use aya::maps::MapData;

use clap::builder::styling;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use env_logger::Builder;
use firo::Trigger;
use flate2::bufread::GzDecoder;
use fs_walk::WalkOptions;
use gene::rules::CompiledRule;
use gene::{Compiler, Engine, escape_invalid_utf8};
use huby::ByteSize;
use kunai::containers::Container;
use kunai::events::{
    BpfProgLoadData, BpfProgTypeInfo, BpfSocketFilterData, CloneData, CommitCredsData, ConnectData,
    Creds, CredsTamperedData, DnsQueryData, ErrorData, EventInfo, ExecveData, ExitData, FileData,
    FileRenameData, FileScanData, FilterInfo, InitModuleData, KillData, KunaiEvent, LossData,
    MmapExecData, MprotectData, NetworkInfo, PrctlData, PtraceData, ScanFile, ScanResult,
    SendDataData, SockAddr, SocketInfo, TargetTask, TaskSection, UnlinkData, UserEvent,
    agent::AgentEventInfo,
};
use kunai::events::{IoUringOp, IoUringSqeData, StartData};
use kunai::info::{AdditionalInfo, ProcKey, StdEventInfo, TaskAdditionalInfo, TaskKey};
use kunai::ioc::IoC;
use kunai::kallsyms::KernelSymbols;
use kunai::util::uname::Utsname;
use kunai::util::uptime::Uptime;
use kunai::util::{
    ask_yes_no, get_current_uid, getrlimit, is_bpf_lsm_enabled, is_public_ip, kill, kill_process,
    md5_data, setrlimit, sha1_data, sha256_data, sha512_data,
};

use kunai::tcp_dns::{DnsMessage, TcpDnsStreams};
use kunai::yara::{Scanner, SourceCode};
use kunai::{cache, util};
use kunai_common::bpf_events::{
    self, DomainResponse, EbpfEvent, MAX_BPF_EVENT_SIZE, PrctlOption, Signal, TaskInfo,
    TcpChunkEvent, Type, domain_responses,
};
use kunai_common::config::Filter;
use kunai_common::consts::PF_KTHREAD;
use kunai_common::io_uring::io_uring_op;
use kunai_common::option::BpfOption;
use kunai_common::user_ns::{IdMap, UserNs};
use kunai_common::uuid::ProcUuid;
use kunai_common::{creds, inspect_err, kernel};

use kunai::util::namespace::{Mnt, Namespace};
use kunai_macros::StrEnum;
use libc::{RLIM_INFINITY, RLIMIT_MEMLOCK};
use log::LevelFilter;
use lru_st::collections::LruHashSet;
use pure_magic::MagicDb;
use serde::{Deserialize, Serialize};

use std::borrow::Cow;
use std::cmp::max;
use std::collections::{BTreeMap, HashMap, HashSet};

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::IpAddr;

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use std::str::FromStr;

use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};

use std::time::{self, Duration};
use std::{process, thread, vec};

use aya::maps::perf::{PerfEventArray, PerfEventArrayBuffer};
use aya::{Ebpf, maps::HashMap as AyaHashMap, util::online_cpus};
use kunai::util::eventfd::EventFd;
use kunai::util::{ktime_get_ns, memory, poll, signals};
use kunai_common::version::KernelVersion;
use libc::c_int;

use aya::VerifierLogLevel;

use log::{debug, error, info, warn};

use kunai::cache::*;

use kunai::config::{self, Config};

use communityid::{Flow, Protocol};

mod process_table;
use process_table::{Process, ProcessTable, Processes, Task, task_is_dead};

const PAGE_SIZE: usize = 4096;
const KERNEL_IMAGE: &str = "kernel";
// largest event seen in real logs is ~1.8 KiB
const JSON_BUF_MAX_CAP: usize = 4 * 1024;
/// Capacity of the buffer batching unbuffered stdout and stderr output.
const OUTPUT_BUF_CAP: usize = 8 * 1024;

/// What execve and clone events carry to build a [`Process`] and its [`Task`].
struct ProcSeed<'a> {
    exe: &'a kunai_common::path::Path,
    argv: &'a kunai_common::buffer::Buffer<{ bpf_events::MAX_ARGV_SIZE }>,
    cgroup: &'a kunai_common::cgroup::Cgroup,
    nodename: Option<&'a bpf_events::Nodename>,
    // clone does not carry it: the child inherits its parent's namespace, or
    // a new one whose maps are not written yet
    user_ns: Option<&'a UserNs>,
}

impl ProcSeed<'_> {
    fn nodename(&self) -> Option<Cow<'_, str>> {
        let bytes = core::ffi::CStr::from_bytes_until_nul(self.nodename?.as_slice())
            .ok()?
            .to_bytes();
        Some(escape_invalid_utf8(bytes))
    }
}

impl<'a> From<&'a bpf_events::ExecveData> for ProcSeed<'a> {
    fn from(d: &'a bpf_events::ExecveData) -> Self {
        Self {
            exe: &d.executable,
            argv: &d.argv,
            cgroup: &d.cgroup,
            nodename: Some(&d.nodename),
            user_ns: Some(&d.user_ns),
        }
    }
}

impl<'a> From<&'a bpf_events::CloneData> for ProcSeed<'a> {
    fn from(d: &'a bpf_events::CloneData) -> Self {
        Self {
            exe: &d.executable,
            argv: &d.argv,
            cgroup: &d.cgroup,
            // nodename resolution might fail in clone
            nodename: (!d.nodename.is_empty()).then_some(&d.nodename),
            user_ns: None,
        }
    }
}

impl Processes {
    fn get_exe(&self, key: ProcKey) -> kunai::events::File<'_> {
        match self.get(&key) {
            Some(p) => kunai::events::File {
                path: p.image.as_path().into(),
                ebpf_meta: p.image_ebpf_meta.as_ref(),
            },
            None => Path::new("?").into(),
        }
    }

    fn get_command_line(&self, key: ProcKey) -> Cow<'_, str> {
        self.get(&key)
            .map(|p| Cow::Borrowed(p.command_line.as_str()))
            .unwrap_or(Cow::Borrowed("?"))
    }

    fn get_exe_and_command_line(
        &self,
        i: &StdEventInfo,
    ) -> (kunai::events::File<'_>, Cow<'_, str>) {
        let ck = i.process_key();
        (self.get_exe(ck), self.get_command_line(ck))
    }

    fn get_task_ancestors(&self, i: &StdEventInfo) -> Vec<Cow<'_, str>> {
        self.get_all_ancestors(i.process_key(), 1)
    }

    fn get_parent_command_line(&self, i: &StdEventInfo) -> Cow<'_, str> {
        let ck = i.process_key();
        self.get(&ck)
            .and_then(|t| t.real_parent_key)
            .and_then(|ptk| self.get(&ptk))
            .map(|c| Cow::Borrowed(c.command_line.as_str()))
            .unwrap_or(Cow::Borrowed("?"))
    }

    fn get_parent_image(&self, i: &StdEventInfo) -> Cow<'_, str> {
        let ck = i.process_key();
        self.get(&ck)
            .and_then(|t| t.real_parent_key)
            .and_then(|ptk| self.get(&ptk))
            .map(|c| escape_invalid_utf8(c.image.as_os_str().as_encoded_bytes()))
            .unwrap_or(Cow::Borrowed("?"))
    }

    fn execve_event<'src>(
        &'src self,
        sink: &mut EventSink,
        info: &'src StdEventInfo,
        bpf_data: &'src bpf_events::ExecveData,
    ) -> UserEvent<'src, ExecveData<'src>> {
        let opt_mnt_ns = EventConsumer::task_mnt_ns(&info.bpf);

        let exe = sink.get_hashes_in_ns(opt_mnt_ns, &cache::Path::from(&bpf_data.executable));

        let (interpreter, interpreter_ebpf_meta) = if bpf_data.executable != bpf_data.interpreter {
            (
                Some(sink.get_hashes_in_ns(opt_mnt_ns, &cache::Path::from(&bpf_data.interpreter))),
                bpf_data.interpreter.metadata.as_ref().into_opt(),
            )
        } else {
            (None, None)
        };

        let data = ExecveData {
            ancestors: self.get_task_ancestors(info),
            parent_command_line: self.get_parent_command_line(info),
            parent_exe: self.get_parent_image(info),
            command_line: self.get_command_line(info.process_key()),
            exe,
            exe_ebpf_meta: bpf_data.executable.metadata.as_ref().into_opt(),
            interpreter,
            interpreter_ebpf_meta,
        };

        UserEvent::new(data, info)
    }

    fn clone_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: &'src bpf_events::CloneData,
    ) -> UserEvent<'src, CloneData<'src>> {
        let data = CloneData {
            ancestors: self.get_task_ancestors(info),
            exe: kunai::events::File {
                path: bpf_data.executable.to_path_buf().into(),
                ebpf_meta: bpf_data.executable.metadata.as_ref().into_opt(),
            },
            command_line: self.get_command_line(info.process_key()),
            flags: bpf_data.flags,
        };
        UserEvent::new(data, info)
    }

    fn prctl_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::PrctlData,
    ) -> UserEvent<'src, PrctlData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let option = PrctlOption::try_from_uint(bpf_data.option)
            .map(|o| Cow::Borrowed(o.as_str()))
            .unwrap_or_else(|_| format!("unknown({})", bpf_data.option).into());

        let data = PrctlData {
            ancestors: self.get_task_ancestors(info),
            exe,
            command_line,
            option,
            arg2: bpf_data.arg2,
            arg3: bpf_data.arg3,
            arg4: bpf_data.arg4,
            arg5: bpf_data.arg5,
            success: bpf_data.success,
        };

        UserEvent::new(data, info)
    }

    fn commit_creds_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::CommitCredsData,
    ) -> UserEvent<'src, CommitCredsData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let data = CommitCredsData {
            ancestors: self.get_task_ancestors(info),
            exe,
            command_line,
            old: Creds::from_bpf_and_additions(bpf_data.old, &info.additional.task, false),
            new: Creds::from_bpf_and_additions(bpf_data.new, &info.additional.task, false),
        };

        UserEvent::new(data, info)
    }

    fn creds_tampered_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        baseline: creds::Creds,
    ) -> UserEvent<'src, CredsTamperedData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);
        // `baseline` carries the per-process values we previously recorded;
        // `info.task_info()` carries what the task is reporting right now.
        // A creds_tampered event is emitted precisely because the two differ
        // on at least one of (uid, gid, cap_effective).
        let actual = info.task_info();

        let data = CredsTamperedData {
            ancestors: self.get_task_ancestors(info),
            exe,
            command_line,
            actual: Creds::from_bpf_and_additions(actual.creds, &info.additional.task, false),
            expected: Creds::from_bpf_and_additions(baseline, &info.additional.task, false),
        };

        UserEvent::new(data, info).with_type(Type::CredsTampered)
    }

    fn file_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: &'src bpf_events::FileData,
    ) -> UserEvent<'src, FileData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);
        // these probes read the metadata before the data is written, so it never matches later
        let is_written_after_event = matches!(
            info.bpf.etype,
            Type::Write | Type::WriteConfig | Type::FileCreate
        );

        let data = FileData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            path: bpf_data.path.to_path_buf().into(),
            path_ebpf_meta: if is_written_after_event {
                None
            } else {
                bpf_data.path.metadata.as_ref().into_opt()
            },
        };

        UserEvent::new(data, info)
    }

    fn unlink_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::UnlinkData,
    ) -> UserEvent<'src, UnlinkData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let data = UnlinkData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            path: bpf_data.path.to_path_buf().into(),
            success: bpf_data.success,
        };

        UserEvent::new(data, info)
    }

    fn bpf_prog_load_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::BpfProgData,
    ) -> UserEvent<'src, BpfProgLoadData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let mut data = BpfProgLoadData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            id: bpf_data.id,
            prog_type: BpfProgTypeInfo {
                id: bpf_data.prog_type,
                name: util::bpf::bpf_type_to_string(bpf_data.prog_type),
            },
            tag: hex::encode(bpf_data.tag),
            attached_func: bpf_data.attached_func_name.into(),
            name: bpf_data.name.into(),
            ksym: bpf_data.ksym.into(),
            bpf_prog: kunai::events::BpfProgInfo {
                md5: "?".into(),
                sha1: "?".into(),
                sha256: "?".into(),
                sha512: "?".into(),
                size: 0,
            },
            verified_insns: bpf_data.verified_insns.into(),
            loaded: bpf_data.loaded,
        };

        if let BpfOption::Some(h) = &bpf_data.hashes {
            data.bpf_prog.md5 = h.md5.into();
            data.bpf_prog.sha1 = h.sha1.into();
            data.bpf_prog.sha256 = h.sha256.into();
            data.bpf_prog.sha512 = h.sha512.into();
            data.bpf_prog.size = h.size;
        }

        UserEvent::new(data, info)
    }

    fn bpf_socket_filter_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::BpfSocketFilterData,
    ) -> UserEvent<'src, BpfSocketFilterData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let data = BpfSocketFilterData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            socket: SocketInfo::from(bpf_data.socket_info),
            filter: FilterInfo {
                md5: md5_data(bpf_data.filter.as_slice()),
                sha1: sha1_data(bpf_data.filter.as_slice()),
                sha256: sha256_data(bpf_data.filter.as_slice()),
                sha512: sha512_data(bpf_data.filter.as_slice()),
                len: bpf_data.filter_len, // size in filter sock_filter blocks
                size: bpf_data.filter.len(), // size in bytes
            },
            attached: bpf_data.attached,
        };

        UserEvent::new(data, info)
    }

    fn mprotect_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::MprotectData,
    ) -> UserEvent<'src, MprotectData<'src>> {
        let (exe, cmd_line) = self.get_exe_and_command_line(info);

        let data = MprotectData {
            ancestors: self.get_task_ancestors(info),
            command_line: cmd_line,
            exe,
            addr: bpf_data.start,
            prot: bpf_data.prot,
        };

        UserEvent::new(data, info)
    }

    fn init_module_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: &'src bpf_events::InitModuleData,
    ) -> UserEvent<'src, InitModuleData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let data = InitModuleData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            syscall: Cow::Borrowed(bpf_data.args.syscall_name()),
            module_name: bpf_data.name.escaped(),
            args: bpf_data.uargs.escaped(),
            loaded: bpf_data.loaded,
        };

        UserEvent::new(data, info)
    }

    fn file_rename_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::FileRenameData,
    ) -> UserEvent<'src, FileRenameData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let data = FileRenameData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            old: bpf_data.old_name.to_path_buf().into(),
            new: bpf_data.new_name.to_path_buf().into(),
        };

        UserEvent::new(data, info)
    }

    fn io_uring_sqe_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::IoUringSqeData,
    ) -> UserEvent<'src, IoUringSqeData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let opcode = io_uring_op::try_from_uint(bpf_data.opcode)
            .ok()
            .map(|o| o.as_str());

        let data = IoUringSqeData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            op: IoUringOp {
                code: bpf_data.opcode,
                name: String::from(opcode.unwrap_or("?")),
            },
        };

        UserEvent::new(data, info)
    }

    fn error_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::ErrorData,
    ) -> UserEvent<'src, ErrorData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let ti = info.task_info();
        // we always display a warning on stderr
        warn!(
            "comm={} pid={} tgid={} guuid={}: {}",
            ti.comm_string(),
            ti.pid,
            ti.tgid,
            ti.tg_uuid.into_uuid(),
            bpf_data.error.as_str(),
        );

        let data = ErrorData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            code: bpf_data.error as u64,
            message: String::from(bpf_data.error.as_str()),
        };

        UserEvent::new(data, info)
    }

    // only the process's own DNS answers count: any other process could forge them
    fn get_resolved(&self, ip: IpAddr, i: &StdEventInfo) -> &str {
        self.get(&i.process_key())
            .and_then(|p| p.resolved.get(&ip))
            .map(String::as_str)
            .unwrap_or("?")
    }

    fn kill_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::KillData,
        random: u32,
        target_tai: &'src TaskAdditionalInfo,
    ) -> UserEvent<'src, KillData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let signal = Signal::from_uint_to_string(bpf_data.signal);

        // we need to set uuid part of target task
        let mut target = bpf_data.target;
        target.set_uuid_random(random);

        // get the command line
        let tk = ProcKey::from(&target);

        let data = KillData {
            ancestors: self.get_task_ancestors(info),
            exe,
            command_line,
            signal,
            target: TargetTask {
                command_line: self.get_command_line(tk),
                exe: self.get_exe(tk),
                task: TaskSection::from_task_info_with_addition(target, target_tai),
            },
        };

        UserEvent::new(data, info)
    }

    fn ptrace_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::PtraceData,
        random: u32,
        target_tai: &'src TaskAdditionalInfo,
    ) -> UserEvent<'src, PtraceData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        // we need to set uuid part of target task
        let mut target = bpf_data.target;
        target.set_uuid_random(random);

        // get the command line
        let tk = ProcKey::from(&target);

        let data = PtraceData {
            ancestors: self.get_task_ancestors(info),
            exe,
            command_line,
            mode: bpf_data.mode,
            target: TargetTask {
                command_line: self.get_command_line(tk),
                exe: self.get_exe(tk),
                task: TaskSection::from_task_info_with_addition(target, target_tai),
            },
        };

        UserEvent::new(data, info)
    }

    fn mmap_exec_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: &'src bpf_events::MmapExecData,
        sink: &mut EventSink,
    ) -> UserEvent<'src, kunai::events::MmapExecData<'src>> {
        let filename = &bpf_data.filename;
        let opt_mnt_ns = EventConsumer::task_mnt_ns(&info.bpf);
        let mmapped_hashes = sink.get_hashes_in_ns(opt_mnt_ns, &cache::Path::from(filename));

        let (exe, command_line) = self.get_exe_and_command_line(info);

        let data = kunai::events::MmapExecData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            mapped: mmapped_hashes,
            mapped_ebpf_meta: filename.metadata.as_ref().into_opt(),
        };

        UserEvent::new(data, info)
    }

    fn connect_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::ConnectData,
    ) -> UserEvent<'src, ConnectData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);
        let src: SockAddr = bpf_data.src.into();
        let dst: SockAddr = bpf_data.dst.into();

        let flow: Flow = Flow::new(
            Protocol::from(bpf_data.socket.proto as u8),
            src.ip,
            src.port,
            dst.ip,
            dst.port,
        );

        let data = ConnectData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            socket: SocketInfo::from(bpf_data.socket),
            src,
            dst: NetworkInfo {
                hostname: Some(self.get_resolved(dst.ip, info).into()),
                ip: dst.ip,
                port: dst.port,
                public: is_public_ip(dst.ip),
                is_v6: dst.ip.is_ipv6(),
            },
            community_id: flow.community_id_v1(0).base64(),
        };

        UserEvent::new(data, info)
    }

    fn send_data_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::SendEntropyData,
    ) -> UserEvent<'src, SendDataData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);
        let dst: SockAddr = bpf_data.dst.into();
        let src: SockAddr = bpf_data.src.into();

        let flow = Flow::new(
            Protocol::from(bpf_data.socket.proto as u8),
            src.ip,
            src.port,
            dst.ip,
            dst.port,
        );

        let data = SendDataData {
            ancestors: self.get_task_ancestors(info),
            exe,
            command_line,
            socket: SocketInfo::from(bpf_data.socket),
            src: bpf_data.src.into(),
            dst: NetworkInfo {
                hostname: Some(self.get_resolved(dst.ip, info).into()),
                ip: dst.ip,
                port: dst.port,
                public: is_public_ip(dst.ip),
                is_v6: dst.ip.is_ipv6(),
            },
            community_id: flow.community_id_v1(0).base64(),
            data_entropy: bpf_data.shannon_entropy(),
            data_size: bpf_data.real_data_size,
        };

        UserEvent::new(data, info)
    }

    fn dns_query_events<'src>(
        &'src self,
        info: &'src StdEventInfo,
        socket: kunai_common::net::SocketInfo,
        src: kunai_common::net::SockAddr,
        server: kunai_common::net::SockAddr,
        responses: Vec<DomainResponse>,
    ) -> Vec<UserEvent<'src, DnsQueryData<'src>>> {
        let mut out = vec![];
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let src: SockAddr = src.into();
        let dst: SockAddr = server.into();
        let si = SocketInfo::from(socket);

        let community_id = Flow::new(
            // this is valid to cast as a u8
            Protocol::from(socket.proto as u8),
            src.ip,
            src.port,
            dst.ip,
            dst.port,
        )
        .community_id_v1(0)
        .base64();

        let ancestors = self.get_task_ancestors(info);

        for r in responses {
            let mut data = DnsQueryData::new();
            data.ancestors = ancestors.clone();
            data.command_line = command_line.clone();
            data.exe = exe.clone();
            data.query = r.qname.clone();
            data.query_type = r.qtype;
            data.response = r.records;
            data.socket = si.clone();
            data.src = src;
            data.dns_server = NetworkInfo {
                hostname: None,
                ip: dst.ip,
                port: dst.port,
                public: is_public_ip(dst.ip),
                is_v6: dst.ip.is_ipv6(),
            };
            data.community_id = community_id.clone();

            out.push(UserEvent::new(data, info));
        }

        out
    }

    fn exit_event<'src>(
        &'src self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::ExitData,
    ) -> UserEvent<'src, ExitData<'src>> {
        let (exe, command_line) = self.get_exe_and_command_line(info);

        let data = ExitData {
            ancestors: self.get_task_ancestors(info),
            command_line,
            exe,
            error_code: bpf_data.error_code,
        };

        UserEvent::new(data, info)
    }
}

struct SystemInfo {
    host_uuid: uuid::Uuid,
    hostname: String,
    mount_ns: Mnt,
}

impl SystemInfo {
    fn from_sys() -> Result<Self, anyhow::Error> {
        let pid = process::id();
        Ok(SystemInfo {
            host_uuid: uuid::Uuid::from_u128(0),
            hostname: fs::read_to_string("/etc/hostname")
                .map(|s| s.trim_end().to_string())
                .unwrap_or_else(|_| "?".into()),
            mount_ns: Mnt::from_pid(pid)
                .map_err(|e| anyhow!("cannot find mnt namespace of kunai: {e}"))?,
        })
    }

    fn with_host_uuid(mut self, uuid: uuid::Uuid) -> Self {
        self.host_uuid = uuid;
        self
    }
}

enum Input {
    Stdin(std::io::Stdin),
    File(std::fs::File),
    GzipFile(Box<GzDecoder<BufReader<File>>>),
}

impl Input {
    fn from_file(f: fs::File) -> Self {
        Self::File(f)
    }

    fn from_gzip_file(f: File) -> Self {
        Self::GzipFile(Box::new(GzDecoder::new(BufReader::new(f))))
    }

    fn from_stdin() -> Self {
        Self::Stdin(std::io::stdin())
    }
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Stdin(stdin) => stdin.read(buf),
            Self::File(f) => f.read(buf),
            Self::GzipFile(d) => d.read(buf),
        }
    }
}

pub enum Output {
    // buffered here, as stdout writes every line through and stderr is
    // unbuffered, so that batching can be decided by the caller
    Stdout(BufWriter<std::io::Stdout>),
    Stderr(BufWriter<std::io::Stderr>),
    // variant too big, boxing suggested by clippy
    File(Box<firo::File>),
    #[cfg(test)]
    Memory(Vec<u8>),
}

impl Output {
    // buffered output keeps the behaviour it had: stdout writes every line
    // through and stderr is unbuffered, which a zero capacity passes on
    fn capacity(buffered: bool) -> usize {
        if buffered { 0 } else { OUTPUT_BUF_CAP }
    }

    fn stdout(buffered: bool) -> Self {
        Self::Stdout(BufWriter::with_capacity(
            Self::capacity(buffered),
            std::io::stdout(),
        ))
    }

    fn stderr(buffered: bool) -> Self {
        Self::Stderr(BufWriter::with_capacity(
            Self::capacity(buffered),
            std::io::stderr(),
        ))
    }
}

impl From<firo::File> for Output {
    fn from(value: firo::File) -> Self {
        Self::File(Box::new(value))
    }
}

impl io::Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stdout(o) => o.write(buf),
            Self::Stderr(o) => o.write(buf),
            Self::File(o) => o.write(buf),
            #[cfg(test)]
            Self::Memory(o) => o.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stdout(o) => o.flush(),
            Self::Stderr(o) => o.flush(),
            Self::File(o) => o.flush(),
            #[cfg(test)]
            Self::Memory(o) => o.flush(),
        }
    }
}

/// enum of supported actions
#[derive(StrEnum)]
enum Action {
    #[str("kill")]
    Kill,
    #[str("scan-files")]
    ScanFiles,
}

impl Action {
    fn description(&self) -> &'static str {
        match self {
            Action::Kill => "kill the process",
            Action::ScanFiles => {
                "scan any file path available in the event with all the Yara rules loaded"
            }
        }
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// State needed to scan, act on and print events, kept apart from
/// [`EventConsumer`] so that events borrowing process tracking state
/// can be processed while it is still borrowed.
struct EventSink<'s> {
    config: Config,
    json_buf: Vec<u8>,
    engine: gene::Engine,
    iocs: HashMap<String, u8>,
    caches: cache::Caches,
    killed_tasks: LruHashSet<uuid::Uuid>,
    output: Output,
    file_scanner: Option<Scanner<'s>>,
    magic_db: MagicDb,
    // used to check if we must generate FileScan events
    scan_events_enabled: bool,
    // actions target live processes and files, so replay disables them
    actions_enabled: bool,
    // set by the live consumer, which flushes unbuffered output when its
    // queue is empty instead of after every event
    flush_when_idle: bool,
    // when output written since the last flush started to wait
    pending_since: Option<time::Instant>,
}

struct EventConsumer<'s> {
    system_info: SystemInfo,
    filter: Filter,
    random: u32,
    table: ProcessTable,
    exited_tasks: u64,
    tcp_dns_streams: TcpDnsStreams,
    sink: EventSink<'s>,
}

/// True if `current` diverges from `baseline` and that divergence hasn't
/// already been reported as `last_reported`.
fn creds_diverged(
    baseline: creds::Creds,
    current: creds::Creds,
    last_reported: Option<creds::Creds>,
) -> bool {
    if baseline == current {
        return false;
    }
    !last_reported.is_some_and(|reported| reported == current)
}

/// Writes out output waiting since `pending`, if any.
fn flush_pending(output: &mut Output, pending: &mut Option<time::Instant>) {
    if pending.take().is_some() {
        output.flush().expect("failed to flush output");
    }
}

impl EventSink<'_> {
    fn get_hashes_in_ns(&mut self, ns: Option<Mnt>, p: &cache::Path) -> Arc<Hashes> {
        if let Some(ns) = ns {
            // reading a file can block for long, output must not wait on it
            let (output, pending) = (&mut self.output, &mut self.pending_since);
            let before_read = || flush_pending(output, pending);
            match self
                .caches
                .get_hashes_in_ns(ns, p, &self.magic_db, before_read)
            {
                Ok(h) => h,
                Err(e) => {
                    let meta = FileMeta {
                        error: Some(format!("{e}")),
                        ..Default::default()
                    };
                    Arc::new(Hashes::with_meta(p.as_path().to_path_buf(), meta))
                }
            }
        } else {
            let meta = FileMeta {
                error: Some("unknown namespace".into()),
                ..Default::default()
            };
            Arc::new(Hashes::with_meta(p.as_path().to_path_buf(), meta))
        }
    }

    fn scan<T>(&mut self, event: &mut T) -> ScanResult
    where
        T: for<'e> KunaiEvent<'e>,
    {
        let mut scan_result = if !self.engine.is_empty() {
            match self.engine.scan(event) {
                Ok(sr) => ScanResult::from(sr),
                Err(b) => {
                    let (sr, e) = *b;
                    error!("event scanning error: {e}");
                    ScanResult::from(sr)
                }
            }
        } else {
            ScanResult::default()
        };

        // no need to scan for IoC if not necessary
        if !self.iocs.is_empty() {
            let iocs = event.iocs();

            let mut matching_iocs = iocs
                .iter()
                .flat_map(|ioc| {
                    self.iocs
                        .get_key_value(&ioc.to_string())
                        .map(|(i, s)| (i, *s))
                })
                .peekable();

            if matching_iocs.peek().is_some() {
                // we add ioc matching to the list of matching rules
                scan_result.update_iocs(matching_iocs);
            }
        }

        scan_result
    }

    fn handle_actions<T>(&mut self, event: &T)
    where
        T: for<'e> KunaiEvent<'e> + Serialize,
    {
        if !self.actions_enabled {
            return;
        }

        let detection_actions = event.get_detection().as_ref().map(|d| &d.actions);
        let filter_actions = event.get_filter().as_ref().map(|f| &f.actions);

        // some actions are allowed only for detections
        let is_kill = detection_actions.is_some_and(|a| a.contains(Action::Kill.as_str()));
        // both rule kinds may ask for a scan, it must still run once
        let is_scan_files = [detection_actions, filter_actions]
            .into_iter()
            .flatten()
            .any(|a| a.contains(Action::ScanFiles.as_str()));

        // for the moment we only support killing the
        // task itself and not its parent. Additional
        // care must be taken to the parent as we need
        // to be sure we are not killing something critical.
        // Generally speaking killing action must be done with
        // care as sending a SIGKILL to a critical process
        // might impact the system.
        if is_kill {
            // SIGKILL kills the whole thread group, so we target the
            // process rather than the thread which raised the event
            let tgid = event.info().task.tgid;
            let guuid = event.info().task.guuid;
            let leader_start_time_ns = ProcUuid::from(guuid).leader_start_time_ns;
            // don't kill ourself: this check is redundant because kunai
            // events aren't supposed to arrive until here but it is a cheap test
            if tgid as u32 != process::id() && !self.killed_tasks.contains(&guuid) {
                // this is the kind of information we want to have
                // at all time so we put this as a warning not to
                // be disabled by the default logging policy
                warn!("sending SIGKILL to PID={tgid}");
                if let Err(e) = kill_process(tgid, leader_start_time_ns, libc::SIGKILL) {
                    error!("error sending SIGKILL to PID={tgid}: {e}")
                }
                // a failed attempt would fail again on later detections
                self.killed_tasks.insert(guuid);
            }
        }

        if self.scan_events_enabled && is_scan_files {
            let _ = self
                .action_scan_files(event)
                .inspect_err(|e| error!("{} action failed: {e}", Action::ScanFiles));
        }
    }

    fn file_scan_event<'a, T>(
        &mut self,
        event: &'a T,
        ns: Mnt,
        file: ScanFile<'_>,
    ) -> UserEvent<'a, FileScanData>
    where
        T: for<'e> KunaiEvent<'e> + Serialize,
    {
        // a file swapped since the event fails the kernel metadata check instead of being scanned
        let cp = match file.ebpf_meta {
            Some(meta) => cache::Path::Bpf {
                path: file.path.to_path_buf(),
                ebpf_meta: Some(*meta),
            },
            None => cache::Path::from(file.path.to_path_buf()),
        };
        // if the scanner is None, signatures stay at their (empty) default
        let scanning = self.file_scanner.is_some();
        let (output, pending) = (&mut self.output, &mut self.pending_since);
        let scan =
            self.caches
                .get_scan_in_ns(ns, &cp, self.file_scanner.as_mut(), &self.magic_db, || {
                    flush_pending(output, pending)
                });
        let (hashes, sigs, err) = match scan {
            Ok(scan) => (scan.hashes, scan.signatures, scan.scan_error),
            Err(e) => {
                // a swap is a sign of attack: keep a trace in system logs like positive scans do
                if matches!(e, cache::Error::FileModSinceKernelEvent(_)) {
                    warn!(
                        "file={} not scanned: {e}, triggered by event uuid={}",
                        file.path.to_string_lossy(),
                        event.info().event.uuid,
                    );
                }
                let meta = FileMeta {
                    error: Some(format!("{e}")),
                    ..Default::default()
                };
                let hashes = Arc::new(Hashes::with_meta(cp.as_path().to_path_buf(), meta));
                (hashes, None, scanning.then(|| format!("{e}")))
            }
        };

        let mut data = FileScanData::from_hashes(hashes);
        data.source_event = event.info().event.uuid;
        if let Some(sigs) = sigs {
            data.positives = sigs.len();
            data.signatures = sigs;
        }
        data.scan_error = err;

        let info = EventInfo::from_other_with_type(event.info().clone(), Type::FileScan);
        UserEvent::with_data_and_info(data, info)
    }

    fn action_scan_files<T>(&mut self, event: &T) -> anyhow::Result<()>
    where
        T: for<'e> KunaiEvent<'e> + Serialize,
    {
        // this check prevents infinite loop for FileScan events
        if event.info().event.id == Type::FileScan.id() {
            return Ok(());
        }

        let ns = match event.info().task.namespaces.mnt {
            Some(ns) => Mnt::from_inum(ns),
            None => return Err(anyhow!("namespace not found")),
        };

        for f in event
            .scannable_files()
            .into_iter()
            // we don't scan file paths being ?
            .filter(|f| f.path != Path::new("?"))
        {
            let mut event = self.file_scan_event(event, ns, f);
            // print a warning if a positive scan happens so that a trace
            // is kept in system logs
            if event.data.positives > 0 {
                warn!(
                    "file={} matches detection signatures={:?} triggered by event uuid={}",
                    f.path.to_string_lossy(),
                    event.data.signatures,
                    event.info().event.uuid,
                );
            }

            // we run through event scanning engine
            let got_printed = self.scan_and_print(&mut event);

            // - we can force printing positive scans even if there is no filtering rule for it
            // - an attempt to print the event if there is an error was made but it generates
            // noisy events. A better way to handle scan errors is to create a filtering rule
            if !got_printed
                && self.config.scanner.show_positive_file_scan
                && event.data.positives > 0
            {
                self.serialize_print(&event);
            }
        }

        Ok(())
    }

    fn serialize_print<T: Serialize>(&mut self, event: &T) -> bool {
        self.json_buf.clear();
        // a huge event must not pin its allocation for the whole run
        if self.json_buf.capacity() > JSON_BUF_MAX_CAP {
            self.json_buf.shrink_to(JSON_BUF_MAX_CAP);
        }

        match serde_json::to_writer(&mut self.json_buf, event) {
            Ok(()) => {
                self.json_buf.push(b'\n');
                self.output
                    .write_all(&self.json_buf)
                    .expect("failed to write json event");
                // if output is unbuffered we flush it
                // unbuffered output allow to have logs written in near
                // real-time into output file
                if !self.config.output.buffered {
                    if self.flush_when_idle {
                        self.pending_since.get_or_insert_with(time::Instant::now);
                    } else {
                        self.output.flush().expect("failed to flush output");
                    }
                }
                return true;
            }
            Err(e) => error!("failed to serialize event to json: {e}"),
        }
        false
    }

    /// Writes out everything serialized so far, unless output is buffered.
    fn flush_unbuffered_output(&mut self) {
        flush_pending(&mut self.output, &mut self.pending_since);
    }

    /// Writes out what was serialized, if the oldest of it waited the
    /// longest time allowed, see [config::Output::max_flush_delay].
    fn flush_overdue_output(&mut self) {
        if self
            .pending_since
            .is_some_and(|t| t.elapsed() >= self.config.output.max_flush_delay())
        {
            self.flush_unbuffered_output();
        }
    }

    fn scan_and_print<T>(&mut self, event: &mut T) -> bool
    where
        T: for<'e> KunaiEvent<'e> + Serialize,
    {
        let mut print = false;

        // default: we have neither rules nor iocs
        // to scan for so we print event
        if self.iocs.is_empty() && self.engine.is_empty() {
            return self.serialize_print(event);
        }

        // scan for iocs and filter/matching rules
        let sr = self.scan(event);
        if let Some(d) = sr.detection {
            let severity = d.severity;
            event.set_detection(d);

            // we print event only if needed
            print = severity >= self.config.scanner.min_severity;
        }

        if let Some(f) = sr.filter {
            event.set_filter(f);
            print = true;
        }

        if print {
            self.serialize_print(event);
        }

        self.handle_actions(event);

        print
    }
}

impl EventConsumer<'_> {
    fn prepare_output(config: &Config) -> anyhow::Result<Output> {
        let output = match &config.output.path.as_str() {
            &"stdout" => String::from("/dev/stdout"),
            &"stderr" => String::from("/dev/stderr"),
            v => v.to_string(),
        };

        let out = match output.as_str() {
            "/dev/stdout" => Output::stdout(config.output.buffered),
            "/dev/stderr" => Output::stderr(config.output.buffered),
            v => {
                let path = PathBuf::from(v);

                if let Some(parent) = path.parent()
                    && !parent.exists()
                {
                    // we only create parent directory
                    DirBuilder::new().mode(0o700).create(parent).map_err(|e| {
                        anyhow!("failed to create output directory {parent:?}: {e}")
                    })?;
                }

                let mut opts = firo::OpenOptions::new();

                opts.mode(0o600);

                if let Some(max_size) = config.output.max_size {
                    opts.max_size(max_size);
                }

                // we create optimal trigger and set it for the file rotation
                opts.opt_trigger(Trigger::from_options(
                    config.output.rotate_interval,
                    config.output.rotate_size,
                ));

                opts.compression(firo::Compression::Gzip)
                    .create_append(v)?
                    .into()
            }
        };
        Ok(out)
    }

    pub fn with_config(config: Config) -> anyhow::Result<Self> {
        // building up system information
        let system_info = SystemInfo::from_sys()?.with_host_uuid(config.host_uuid);

        let scan_events_enabled = config
            .events
            .iter()
            .any(|(&ty, e)| ty == Type::FileScan && e.is_enabled());

        let output = Self::prepare_output(&config)?;

        let filter = Filter::try_from(&config)?;

        let mut ep = Self {
            system_info,
            filter,
            random: util::getrandom::<u32>()?,
            table: ProcessTable::with_capacity(512),
            exited_tasks: 0,
            tcp_dns_streams: TcpDnsStreams::default(),
            sink: EventSink {
                config,
                json_buf: Vec::new(),
                engine: Engine::new(),
                iocs: HashMap::new(),
                caches: Caches::with_max_entries(10000),
                killed_tasks: LruHashSet::with_max_entries(512),
                output,
                file_scanner: None,
                magic_db: magic_db::load().map_err(|e| anyhow!("failed to open magic-db: {e}"))?,
                scan_events_enabled,
                actions_enabled: true,
                flush_when_idle: false,
                pending_since: None,
            },
        };

        // initializing yara rules
        ep.init_file_scanner()?;

        // initializing event scanner
        ep.init_event_scanner()?;

        // initialize IoCs
        ep.init_iocs()?;

        // should not raise any error, we just print it
        let _ = inspect_err! {
            ep.init_tasks_from_procfs(),
            |e: &anyhow::Error| warn!("failed to initialize tasks with procfs: {}", e)
        };

        Ok(ep)
    }

    fn init_file_scanner(&mut self) -> anyhow::Result<()> {
        let wo = WalkOptions::new()
            // we list only files
            .files()
            // will list only files
            // with following extensions
            .extension("yar")
            .extension("yara")
            // don't go recursive
            .max_depth(0);

        let mut c = yara_x::Compiler::new();

        let mut files_loaded = 0;
        for p in self.sink.config.scanner.yara.iter() {
            debug!("looking for yara rules in: {}", p.to_string_lossy());
            let w = wo.clone().walk(p);
            for r in w {
                let rule_file = r?;
                info!(
                    "loading yara rule(s) from file: {}",
                    rule_file.to_string_lossy()
                );
                let src = SourceCode::from_rule_file(rule_file)?;
                c.add_source(src.to_native())?;
                files_loaded += 1;
            }
        }

        // we don't actually initialize an empty scanner
        if files_loaded == 0 {
            return Ok(());
        }

        let scanner = Scanner::with_rules(c.build());
        if let Ok(mut s) = scanner.lock() {
            s.max_scan_size(FILE_SIZE_SCAN_LIMIT as usize);
        }
        self.sink.file_scanner = Some(scanner);

        Ok(())
    }

    fn load_kunai_rule_file<P: AsRef<Path>>(
        &mut self,
        compiler: &mut Compiler,
        rule_file: P,
    ) -> anyhow::Result<()> {
        let rule_file = rule_file.as_ref();

        info!(
            "loading detection/filter rules from: {}",
            rule_file.to_string_lossy()
        );

        for document in serde_yaml::Deserializer::from_reader(File::open(rule_file)?) {
            // we deserialize into a value so that we can process string event ids
            let mut value = serde_yaml::Value::deserialize(document)?;

            // get rule name. We don't check here if there is a name as
            // later parsing is supposed to catch it.
            let rule_name = value
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| String::from("unknown"));

            if let Some(events) = value
                .get_mut("match-on")
                .and_then(|mo| mo.get_mut("events"))
                .and_then(|e| e.get_mut("kunai"))
                .and_then(|events| events.as_sequence_mut())
            {
                for v in events.iter_mut() {
                    // we handle string event name
                    if let Some(event_name) = v.as_str() {
                        let id = if event_name.starts_with('-') {
                            let event_name = event_name.trim_start_matches('-');
                            let ty = Type::from_str(event_name).map_err(|_| {
                                anyhow!(
                                    "file={} rule={rule_name} parse error: unknown event name \
                                     {event_name}",
                                    rule_file.to_string_lossy()
                                )
                            })?;
                            -i64::from(ty as u32)
                        } else {
                            let ty = Type::from_str(event_name).map_err(|_| {
                                anyhow!(
                                    "file={} rule={rule_name} parse error: unknown event name \
                                     {event_name}",
                                    rule_file.to_string_lossy()
                                )
                            })?;
                            i64::from(ty as u32)
                        };

                        // we actually replace string by i64
                        *v = serde_yaml::Value::Number(id.into());
                    }
                }
            }

            // we insert rule into the engine
            compiler.load(gene::Rule::deserialize(value).map_err(|e| {
                anyhow!(
                    "file={} rule={rule_name} parse error: {e}",
                    rule_file.to_string_lossy()
                )
            })?)?;
        }

        Ok(())
    }

    fn compile_kunai_rules(&mut self) -> anyhow::Result<Compiler> {
        let mut compiler = Compiler::new();

        // loading rules in the engine
        if self.sink.config.scanner.rules.is_empty() {
            return Ok(compiler);
        }

        let rules_wo = WalkOptions::new()
            // we list only files
            .files()
            // with following extensions
            .extension("kun")
            .extension("kunai")
            .extension("gen")
            .extension("gene")
            .sort(true)
            // don't go recursive
            .max_depth(0);

        let tpl_wo = WalkOptions::new()
            // we list only files
            .files()
            // with following extensions
            .extension("yaml")
            .extension("yml")
            .sort(true)
            // don't go recursive
            .max_depth(0);

        for p in self.sink.config.scanner.rules.clone().iter() {
            if !p.exists() {
                error!(
                    "kunai rule loader: no such file or directory {}",
                    p.to_string_lossy()
                );
            } else if p.is_file() {
                // we load file regardless of its extension
                self.load_kunai_rule_file(&mut compiler, p)?;
            } else if p.is_dir() {
                // loading rule templates located in directory
                for t in tpl_wo.clone().walk(p) {
                    let p = t?;
                    info!("loading template: {}", p.to_string_lossy());
                    let reader = File::open(p)?;
                    compiler.load_templates_from_reader(reader)?;
                }

                // load rule files
                for r in rules_wo.clone().walk(p) {
                    self.load_kunai_rule_file(&mut compiler, r?)?;
                }
            }
        }

        Ok(compiler)
    }

    fn init_event_scanner(&mut self) -> anyhow::Result<()> {
        self.sink.engine = Engine::try_from(self.compile_kunai_rules()?)?;
        info!(
            "detection engine initialized rules={}",
            self.sink.engine.rules_count()
        );
        Ok(())
    }

    fn init_iocs(&mut self) -> anyhow::Result<()> {
        // loading iocs
        if self.sink.config.scanner.iocs.is_empty() {
            return Ok(());
        }

        let wo = WalkOptions::new()
            // we list only files
            .files()
            // will list only files
            // with following extensions
            .extension("ioc")
            // don't go recursive
            .max_depth(0);

        for p in self.sink.config.scanner.iocs.clone().iter() {
            if !p.exists() {
                error!(
                    "ioc file loader: no such file or directory {}",
                    p.to_string_lossy()
                )
            } else if p.is_file() {
                self.load_iocs(p)
                    .map_err(|e| anyhow!("failed to load IoC file {}: {e}", p.to_string_lossy()))?;
            } else if p.is_dir() {
                let w = wo.clone().walk(p);
                for r in w {
                    let f = r?;
                    self.load_iocs(&f).map_err(|e| {
                        anyhow!("failed to load IoC file {}: {e}", f.to_string_lossy())
                    })?;
                }
            }
        }

        info!("number of IoCs loaded: {}", self.sink.iocs.len());

        Ok(())
    }

    fn load_iocs<P: AsRef<Path>>(&mut self, p: P) -> io::Result<()> {
        let p = p.as_ref();
        let f = io::BufReader::new(File::open(p)?);

        for line in f.lines() {
            let line = line?;
            let ioc: IoC = serde_json::from_str(&line)?;
            self.sink
                .iocs
                .entry(ioc.value)
                .and_modify(|e| *e = max(*e, ioc.severity))
                .or_insert(ioc.severity);
        }

        Ok(())
    }

    fn init_tasks_from_procfs(&mut self) -> anyhow::Result<()> {
        for p in (procfs::process::all_processes()?).flatten() {
            // flatten takes only the Ok() values of processes
            if let Err(e) = self.set_task_from_procfs(&p) {
                warn!(
                    "failed to initialize correlation for procfs process PID={}: {e}",
                    p.pid
                )
            }
        }

        // we try to resolve containers from tasks found in procfs
        for (tk, pk) in self
            .table
            .processes
            .iter()
            .map(|(&k, v)| (k, v.real_parent_key))
            .collect::<Vec<(ProcKey, Option<ProcKey>)>>()
        {
            if let Some(parent) = pk {
                if let Some(t) = self.table.processes.get_mut(&tk) {
                    // trying to find container type in cgroups
                    t.container = self
                        .table
                        .tasks
                        .get(&t.leader)
                        .and_then(|l| Container::from_cgroups(&l.cgroups));
                    if t.container.is_some() {
                        // we don't need to do the ancestor's lookup
                        continue;
                    }
                }

                // lookup in ancestors
                // the borrow of processes must end before we update it
                let container =
                    Container::from_ancestors(&self.table.processes.get_all_ancestors(parent, 0));
                if let Some(c) = container {
                    self.table
                        .processes
                        .entry(tk)
                        .and_modify(|task| task.container = Some(c));
                }
            }
        }

        Ok(())
    }

    /// Same as what eBPF reads on execve. The maps list kernel ids
    /// as we read them from the initial user namespace.
    fn user_ns_from_procfs(p: &procfs::process::Process) -> Option<UserNs> {
        let id_map = |file: &str| -> Option<IdMap> {
            let path = format!("/proc/{}/{file}", p.pid);
            let map = fs::read_to_string(&path).ok()?.parse().ok();
            if map.is_none() {
                debug!("failed to parse {path}");
            }
            map
        };

        let inum = p.namespaces().ok()?.0.get(OsStr::new("user"))?.identifier;
        Some(UserNs {
            inum: inum as u32,
            uid_map: id_map("uid_map")?,
            gid_map: id_map("gid_map")?,
        })
    }

    fn set_task_from_procfs(&mut self, p: &procfs::process::Process) -> anyhow::Result<()> {
        let stat = p.stat()?;

        let parent_pid = p.status()?.ppid;
        let parent_key = {
            if parent_pid != 0 {
                let parent = procfs::process::Process::new(parent_pid)?;
                Some(ProcKey::try_from(&parent)?)
            } else {
                None
            }
        };

        let tk = ProcKey::try_from(p)?;

        if self.table.processes.contains_key(&tk) {
            return Ok(());
        }

        let image = {
            if stat.flags & 0x200000 == 0x200000 {
                KERNEL_IMAGE.into()
            } else {
                p.exe().unwrap_or_else(|_| "?".into())
            }
        };

        // we gather cgroups
        let cgroups = p
            .cgroups()?
            .0
            .into_iter()
            .map(|cg| cg.pathname)
            .collect::<Arc<[String]>>();

        let user_ns =
            Self::user_ns_from_procfs(p).and_then(|ns| self.sink.caches.cache_user_ns(&ns));

        let leader = TaskKey::try_from(p)?;
        let mut threads = HashSet::new();

        // all threads must be registered, otherwise a leader exiting before
        // its siblings emit any event would leave the process seen as dead
        for t in p.tasks()?.flatten() {
            // threads may exit while we iterate
            let (Ok(stat), Ok(status), Ok(key)) = (t.stat(), t.status(), TaskKey::try_from(&t))
            else {
                continue;
            };

            // only the leader can be a zombie (other threads are reaped at once)
            self.table.track_procfs_task(
                &mut threads,
                key,
                stat.state,
                Task {
                    proc_key: tk,
                    tgid: p.pid,
                    pid: t.tid,
                    cgroups: Arc::clone(&cgroups),
                    nodename: None,
                    user_ns: user_ns.clone(),
                    expected_creds: creds::Creds {
                        uid: status.ruid,
                        gid: status.rgid,
                        euid: status.euid,
                        egid: status.egid,
                        suid: status.suid,
                        sgid: status.sgid,
                        fsuid: status.fuid,
                        fsgid: status.fgid,
                        cap_effective: status.capeff,
                        cap_permitted: status.capprm,
                        cap_inheritable: status.capinh,
                    },
                    reported_creds: None,
                    last_seen_alive: 0,
                },
            );
        }

        let task = Process {
            image,
            // procfs gives no kernel view of the image: its scans read it by path
            image_ebpf_meta: None,
            command_line: p
                .cmdline()
                .map(|c| c.join(" "))
                .unwrap_or_else(|_| "?".into()),
            pid: p.pid,
            leader,
            kthread: stat.flags & PF_KTHREAD == PF_KTHREAD,
            resolved: HashMap::new(),
            container: None,
            real_parent_key: parent_key,
            children: HashSet::new(),
            threads,
            parent_task_info: None,
            procfs: true,
            reparented: false,
        };

        self.table.processes.insert(tk, task);

        Ok(())
    }

    fn update_resolved(&mut self, ip: IpAddr, resolved: &str, i: &StdEventInfo) {
        // updating loopback resolution is not good
        if ip.is_loopback() {
            return;
        }

        let ck = i.process_key();

        // update local resolve table
        self.table.processes.get_mut(&ck).map(|c| {
            c.resolved
                .entry(ip)
                .and_modify(|r| *r = resolved.to_owned())
                .or_insert_with(|| resolved.to_owned())
        });
    }

    fn mnt_ns_from_task(ti: &bpf_events::TaskInfo) -> Option<Mnt> {
        ti.namespaces.mnt.into_opt().map(Mnt::from_inum)
    }

    /// method acting as a central place to get the mnt namespace of a
    /// parent task and printing out an error if not found
    fn task_mnt_ns(ei: &bpf_events::EventInfo) -> Option<Mnt> {
        match Self::mnt_ns_from_task(&ei.process) {
            Some(o) => Some(o),
            None => {
                debug!(
                    "no mnt namespace for event: type={} event_uuid={}",
                    ei.etype,
                    ei.uuid.into_uuid()
                );
                None
            }
        }
    }

    /// method acting as a central place to get the mnt namespace of a
    /// task and printing out an error if not found
    fn parent_mnt_ns(ei: &bpf_events::EventInfo) -> Option<Mnt> {
        match Self::mnt_ns_from_task(&ei.parent) {
            Some(o) => Some(o),
            None => {
                debug!(
                    "no mnt namespace for event: type={} event_uuid={}",
                    ei.etype,
                    ei.uuid.into_uuid()
                );
                None
            }
        }
    }

    fn update_dns_resolved(&mut self, info: &StdEventInfo, responses: &[DomainResponse]) {
        for r in responses {
            for a in r.records.iter() {
                if let Ok(ip) = a.parse::<IpAddr>() {
                    self.update_resolved(ip, &r.qname, info);
                }
            }
        }
    }

    fn handle_dns_responses(
        &mut self,
        info: &StdEventInfo,
        socket: kunai_common::net::SocketInfo,
        src: kunai_common::net::SockAddr,
        server: kunai_common::net::SockAddr,
        responses: Vec<DomainResponse>,
    ) {
        self.update_dns_resolved(info, &responses);
        for e in self
            .table
            .processes
            .dns_query_events(info, socket, src, server, responses)
            .iter_mut()
        {
            self.sink.scan_and_print(e);
        }
    }

    fn handle_tcp_chunk(&mut self, e: &TcpChunkEvent) {
        if !self.filter.is_enabled(Type::DnsQuery) {
            return;
        }

        let chunk = &e.data;
        let messages = self.tcp_dns_streams.push(chunk);
        if messages.is_empty() {
            return;
        }

        let mut std_info = self.build_std_event_info(e.info);
        std_info.override_type(Type::DnsQuery);

        for message in messages {
            let DnsMessage::Complete(message) = message else {
                debug!("truncated DNS answer over TCP from {:?}", chunk.dst);
                continue;
            };
            let responses = match domain_responses(&message) {
                Ok(responses) => responses,
                Err(err) => {
                    debug!(
                        "failed to parse DNS answer over TCP from {:?}: {err}",
                        chunk.dst
                    );
                    continue;
                }
            };
            self.handle_dns_responses(&std_info, chunk.socket, chunk.src, chunk.dst, responses);
        }
    }

    fn exit_cleanup(&mut self, info: &StdEventInfo) {
        let pk = info.process_key();
        let process_exited = self.table.untrack_task(
            info.task_info(),
            pk,
            matches!(info.bpf.etype, Type::ExitGroup),
        );

        if process_exited {
            self.on_process_exit(&pk);

            // we trigger some very specific cleanup
            if self.exited_tasks.is_multiple_of(1000) {
                self.sweep_stale_tasks(info.bpf.timestamp);
                let shadow_proc = self.find_shadow_procs();
                // we remove shadow processes
                self.table
                    .processes
                    .retain(|pk, _| !shadow_proc.contains(pk));
                self.table.shrink_to_cap();
            }

            self.exited_tasks = self.exited_tasks.wrapping_add(1);
        }
    }

    fn on_process_exit(&mut self, pk: &ProcKey) {
        self.sink.caches.untrack_mnt_ns(pk);

        if let Some(t) = self.table.processes.get(pk) {
            if !self.proc_has_running_descendent(pk) && !t.procfs {
                // if the task has no descendent and is not coming from procfs
                // we can remove it from the table.
                self.table.processes.remove(pk);
            } else {
                // the process has some running descendent, thus it needs to be
                // kept in the table to construct a sound ancestors list for descendent(s).
                // However we can free up some memory and tag the task as exited
                self.table.processes.entry(*pk).and_modify(|t| t.on_exit());
            }
        }
    }

    fn start_event<'src>(&self, info: &'src StdEventInfo) -> UserEvent<'src, StartData> {
        let mut data = StartData::new();

        // setting kunai related info
        data.kunai.version = env!("CARGO_PKG_VERSION").into();
        let self_exe = PathBuf::from("/proc/self/exe");
        data.kunai.exe = Hashes::from_path_ref(
            self_exe.clone().canonicalize().unwrap_or(self_exe),
            &self.sink.magic_db,
        );

        data.kunai.config.sha256 = self.sink.config.sha256().ok().unwrap_or_else(|| "?".into());

        // setting up uptime and boottime
        if let Ok(uptime) = Uptime::from_sys().inspect_err(|e| error!("failed to get uptime: {e}"))
        {
            data.system.uptime = Some(uptime.as_secs());
            data.system.boot_time = uptime.boot_time().ok();
        }

        // setting utsname info
        if let Ok(uts) = Utsname::from_sys() {
            data.system.sysname = uts.sysname().unwrap_or_else(|_| "?".into()).into();
            data.system.release = uts.release().unwrap_or_else(|_| "?".into()).into();
            data.system.version = uts.version().unwrap_or_else(|_| "?".into()).into();
            data.system.machine = uts.machine().unwrap_or_else(|_| "?".into()).into();
            data.system.domainname = uts.domainname().unwrap_or_else(|_| "?".into()).into();
        }

        UserEvent::new(data, info)
    }

    fn loss_event<'src>(
        &self,
        info: &'src StdEventInfo,
        bpf_data: bpf_events::LossData,
    ) -> UserEvent<'src, LossData> {
        UserEvent::new(LossData::from(&bpf_data), info)
    }

    // Lost exit events would otherwise keep tasks, and thus their process, alive
    // forever.
    fn sweep_stale_tasks(&mut self, now: u64) {
        for pk in self.table.sweep_stale_tasks(now, task_is_dead) {
            self.on_process_exit(&pk);
        }
    }

    // shadow processes are processes still in the hashmap but which have exited and
    // have all descendents exited. They are not useful anymore because they are not needed
    // to reconstruct ancestors.
    fn find_shadow_procs(&self) -> HashSet<ProcKey> {
        let mut no_running_desc = HashSet::with_capacity(self.table.processes.len());

        for pk in self
            .table
            .processes
            .iter()
            // we don't process collected from procfs
            .filter(|(_, p)| !p.procfs)
            // we don't want running processes
            .filter(|(_, p)| !p.is_alive())
            .map(|(k, _)| *k)
        {
            // if our parent has no running descendent we know we do too
            if let Some(rpk) = self
                .table
                .processes
                .get(&pk)
                .and_then(|p| p.real_parent_key)
                .as_ref()
                && no_running_desc.contains(rpk)
            {
                no_running_desc.insert(pk);
                continue;
            }

            if !self.proc_has_running_descendent(&pk) {
                no_running_desc.insert(pk);
            }
        }

        no_running_desc
    }

    fn proc_has_running_descendent(&self, pk: &ProcKey) -> bool {
        if let Some(p) = self.table.processes.get(pk) {
            for ck in p.children.iter() {
                if let Some(child) = self.table.processes.get(ck) {
                    // if we have one child that didn't exit
                    if child.is_alive() {
                        return true;
                    }

                    // if one descendent of our childen is running
                    if self.proc_has_running_descendent(ck) {
                        return true;
                    }
                }
            }
        }
        false
    }

    // Takes the raw event info so that tables are updated before the
    // StdEventInfo of the event is built from them.
    fn on_execve(&mut self, i: &bpf_events::EventInfo, data: &bpf_events::ExecveData) {
        let seed = ProcSeed::from(data);
        let cgroups = self.update_task_from_seed(&i.process, &seed);

        // the process gets a new image, we start from scratch but
        // keep track of the real parent in case of zombie task
        let pk = ProcKey::from(&i.process);
        let old = self.table.untrack_exec_proc(pk);
        let parent_key = old
            .as_ref()
            .and_then(|p| p.real_parent_key)
            .unwrap_or_else(|| ProcKey::from(&i.parent));
        let parent_task_info = old.and_then(|p| p.parent_task_info).unwrap_or(i.parent);
        self.new_process(&i.process, &seed, &cgroups, parent_key, parent_task_info);
    }

    // Same as on_execve regarding raw event info.
    fn on_clone(&mut self, i: &bpf_events::EventInfo, data: &bpf_events::CloneData) {
        let seed = ProcSeed::from(data);
        let cgroups = self.update_task_from_seed(&i.process, &seed);

        // a new thread of a known process, track_task already registered it
        if self
            .table
            .processes
            .contains_key(&ProcKey::from(&i.process))
        {
            return;
        }
        // a fork, or a thread whose process we missed (lost events)
        self.new_process(
            &i.process,
            &seed,
            &cgroups,
            ProcKey::from(&i.parent),
            i.parent,
        );
    }

    fn resolve_cgroups(ti: &TaskInfo, seed: &ProcSeed) -> Vec<String> {
        let cgroup = seed.cgroup;

        // we encountered some cgroup parsing error in eBPF
        // so we need to resolve cgroup in userland
        match cgroup.error {
            BpfOption::None => vec![cgroup.to_string()],
            BpfOption::Some(_) => {
                if let Ok(cgroups) = procfs::process::Process::new(ti.pid).and_then(|p| p.cgroups())
                {
                    // we return cgroup from procfs
                    cgroups
                        .0
                        .into_iter()
                        .map(|cg| cg.pathname)
                        .collect::<Vec<String>>()
                } else {
                    // we report an error
                    warn!(
                        "failed to resolve cgroup for pid={} guuid={}",
                        ti.pid,
                        ti.tg_uuid.into_uuid().hyphenated()
                    );
                    // still get a chance to do something with cgroup
                    vec![cgroup.to_string()]
                }
            }
        }
    }

    /// Sets cgroups, nodename and user namespace of the emitting [`Task`] and
    /// returns its cgroups.
    fn update_task_from_seed(&mut self, ti: &TaskInfo, seed: &ProcSeed) -> Arc<[String]> {
        let tk = TaskKey::from(ti);
        let cgroups = Self::resolve_cgroups(ti, seed);

        // threads mostly share the leader's values, so we share its Arcs
        let leader = self
            .table
            .processes
            .get(&ProcKey::from(ti))
            .and_then(|p| self.table.tasks.get(&p.leader));
        let shared_cgroups = match leader {
            Some(l) if *l.cgroups == *cgroups => Arc::clone(&l.cgroups),
            _ => Arc::from(cgroups),
        };
        let nodename = seed.nodename();
        let shared_nodename = match leader.and_then(|l| l.nodename.as_ref()) {
            Some(n) if Some(n.as_ref()) == nodename.as_deref() => Some(Arc::clone(n)),
            _ => nodename.map(Arc::from),
        };
        let shared_user_ns = seed.user_ns.map(|ns| self.sink.caches.cache_user_ns(ns));

        let task = self.table.tasks.get_mut(&tk);
        debug_assert!(task.is_some(), "task must be tracked");
        if let Some(task) = task {
            task.cgroups = Arc::clone(&shared_cgroups);
            task.nodename = shared_nodename;
            // otherwise the inherited one is kept, see build_task_additional_info
            if let Some(user_ns) = shared_user_ns {
                task.user_ns = user_ns;
            }
        }
        shared_cgroups
    }

    fn new_process(
        &mut self,
        ti: &TaskInfo,
        seed: &ProcSeed,
        cgroups: &[String],
        parent_key: ProcKey,
        parent_task_info: TaskInfo,
    ) {
        let (image, image_ebpf_meta) = if ti.is_kernel_thread() {
            (KERNEL_IMAGE.into(), None)
        } else {
            (seed.exe.to_path_buf(), seed.exe.metadata.into_opt())
        };

        self.table.insert_process(
            ti,
            image,
            image_ebpf_meta,
            seed.argv.to_argv().join(" "),
            cgroups,
            parent_key,
            parent_task_info,
        );
    }

    fn handle_hash_event(&mut self, info: StdEventInfo, bpf_data: bpf_events::HashData) {
        let opt_mnt_ns = Self::task_mnt_ns(&info.bpf);
        self.sink
            .get_hashes_in_ns(opt_mnt_ns, &cache::Path::from(&bpf_data.path));
    }

    fn build_task_additional_info(
        &mut self,
        mnt_ns: Mnt,
        ti: &bpf_events::TaskInfo,
    ) -> TaskAdditionalInfo {
        let host_ns = self.system_info.mount_ns;
        let mut tables = |ns: Mnt| {
            self.sink
                .caches
                .get_user_group_in_ns(ns)
                .inspect_err(|e| {
                    let mut ti = *ti;
                    // fixes the random part to have a searchable uuid for error investigation
                    ti.set_uuid_random(self.random);
                    // make this debug as it can be quite verbose in some cases
                    debug!(
                        "failed to get task guuid={} user/group in mnt_ns={}: {e}",
                        ti.tg_uuid.into_uuid(),
                        ns.inum
                    )
                })
                .unwrap_or_default()
        };

        let (users, groups) = tables(mnt_ns);
        let (host_users, host_groups) = if mnt_ns == host_ns {
            (users.clone(), groups.clone())
        } else {
            tables(host_ns)
        };

        // the task may have changed user namespace since its last execve or clone
        let user_ns = ti.namespaces.user.into_opt().and_then(|inum| {
            let caches = &mut self.sink.caches;
            self.table
                .task_user_ns(&TaskKey::from(ti), inum, |inum| caches.get_user_ns(inum))
        });

        TaskAdditionalInfo {
            users,
            groups,
            host_users,
            host_groups,
            user_ns,
        }
    }

    // Create tasks lazily, some never go through a clone
    // event (kernel threads, lost events). Exiting tasks must not be
    // resurrected, it would keep their process alive.
    fn track_task(&mut self, i: &bpf_events::EventInfo) {
        if matches!(i.etype, Type::Exit | Type::ExitGroup) {
            return;
        }
        self.table.track_task(&i.process, i.timestamp);
    }

    fn build_std_event_info(&mut self, i: bpf_events::EventInfo) -> StdEventInfo {
        let opt_mnt_ns = Self::task_mnt_ns(&i);

        let mut std_info = StdEventInfo::from_bpf(i, self.random);

        let tk = TaskKey::from(&i.process);

        let host = kunai::info::HostInfo {
            name: self.system_info.hostname.clone(),
            uuid: self.system_info.host_uuid,
        };

        let mut container = None;
        let mut task = None;
        let mut parent = None;

        if let Some(mnt_ns) = opt_mnt_ns {
            if mnt_ns != self.system_info.mount_ns {
                let t = self.table.processes.get(&std_info.process_key());
                container = Some(kunai::info::ContainerInfo {
                    name: self
                        .table
                        .tasks
                        .get(&tk)
                        .and_then(|t| t.nodename.as_deref())
                        .unwrap_or("?")
                        .into(),
                    ty: t.and_then(|cd| cd.container),
                });
            }
            // getting task additional info
            task = Some(self.build_task_additional_info(mnt_ns, &i.process));
        }

        // parent info must be derived after a possible re-parenting fix-up
        self.table.fixup_real_parent(&mut std_info);

        // getting user and group information for parent task
        if let Some(parent_ns) = Self::parent_mnt_ns(&std_info.bpf) {
            let pti = std_info.bpf.parent;
            parent = Some(self.build_task_additional_info(parent_ns, &pti));
        }

        std_info.with_additional_info(AdditionalInfo {
            host,
            container,
            task: task.unwrap_or_default(),
            parent: parent.unwrap_or_default(),
        })
    }

    fn cache_namespaces(&mut self, i: &bpf_events::EventInfo) {
        if let Some(t_mnt_ns) = Self::task_mnt_ns(i) {
            let pid = i.process.pid;
            // threads exiting after exit_group would track a dead process again
            let track = (!matches!(i.etype, Type::Exit | Type::ExitGroup))
                .then(|| ProcKey::from(&i.process));
            if let Err(e) = self.sink.caches.cache_mnt_ns(pid, t_mnt_ns, track) {
                debug!("failed to cache namespace pid={pid} ns={t_mnt_ns}: {e}");
            }
        }

        if let Some(p_mnt_ns) = Self::parent_mnt_ns(i) {
            let pid = i.parent.pid;
            let pk = ProcKey::from(&i.parent);
            // an already exited parent would never be untracked again and
            // would pin its namespace, the LRU takes care of those
            let track = self
                .table
                .processes
                .get(&pk)
                .is_some_and(|p| p.is_alive())
                .then_some(pk);
            if let Err(e) = self.sink.caches.cache_mnt_ns(pid, p_mnt_ns, track) {
                debug!("failed to cache namespace pid={pid} ns={p_mnt_ns}: {e}");
            }
        }
    }

    fn check_creds_baseline(&mut self, evt: &EbpfEvent) {
        if !self.filter.is_enabled(Type::CredsTampered) {
            return;
        }
        let info = evt.info();
        let tk = TaskKey::from(&info.process);
        // If we don't have a Task entry yet — silently no-op.
        let Some(task) = self.table.tasks.get(&tk) else {
            return;
        };
        let baseline = task.expected_creds;
        let current = info.process.creds;

        if !creds_diverged(baseline, current, task.reported_creds) {
            return;
        }

        let std_info = self.build_std_event_info(*info);
        let mut tampered = self
            .table
            .processes
            .creds_tampered_event(&std_info, baseline);
        self.sink.scan_and_print(&mut tampered);

        // we only keep track of what we reported so that we don't re-fire on
        // every subsequent event. The baseline is left untouched on purpose,
        // it must keep holding what commit_creds() last installed, otherwise
        // a single divergence poisons it and cascades into further events.
        if let Some(t) = self.table.tasks.get_mut(&tk) {
            t.reported_creds = Some(current);
        }
    }

    fn handle_event(&mut self, evt: EbpfEvent) {
        self.cache_namespaces(evt.info());
        self.track_task(evt.info());

        // check for credential tampering on every event except those which
        // cannot be compared against the baseline:
        //   - CommitCreds: refreshes the baseline, not compared against it
        //   - Execve:      commit_creds() just reported the real new creds
        //   - Clone:       carries the parent's creds, not this task's own
        //   - Hash:        copies an Execve/MmapExec event's info and skips
        //                  the ordered pipe (see pass_through_events()), so
        //                  it can race ahead of the commit_creds it depends on
        // For every other event the baseline must already match what the
        // task currently carries.
        if !matches!(
            evt,
            EbpfEvent::CommitCreds(_)
                | EbpfEvent::Execve(_)
                | EbpfEvent::Clone(_)
                | EbpfEvent::Hash(_)
        ) {
            self.check_creds_baseline(&evt);
        }

        match evt {
            EbpfEvent::Execve(e) => {
                self.on_execve(&e.info, &e.data);

                if self.filter.is_enabled(e.info.etype) {
                    let std_info = self.build_std_event_info(e.info);
                    let mut e =
                        self.table
                            .processes
                            .execve_event(&mut self.sink, &std_info, &e.data);

                    self.sink.scan_and_print(&mut e);
                }
            }

            EbpfEvent::Clone(e) => {
                self.on_clone(&e.info, &e.data);

                if self.filter.is_enabled(Type::Clone) {
                    let std_info = self.build_std_event_info(e.info);
                    let mut e = self.table.processes.clone_event(&std_info, &e.data);
                    self.sink.scan_and_print(&mut e);
                }
            }

            EbpfEvent::Prctl(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.prctl_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::Kill(e) => {
                let std_info = self.build_std_event_info(e.info);
                let target_tai = Self::mnt_ns_from_task(&e.data.target)
                    .map(|ns| self.build_task_additional_info(ns, &e.data.target))
                    .unwrap_or_default();
                let mut e =
                    self.table
                        .processes
                        .kill_event(&std_info, e.data, self.random, &target_tai);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::Ptrace(e) => {
                let std_info = self.build_std_event_info(e.info);
                let target_tai = Self::mnt_ns_from_task(&e.data.target)
                    .map(|ns| self.build_task_additional_info(ns, &e.data.target))
                    .unwrap_or_default();
                let mut e =
                    self.table
                        .processes
                        .ptrace_event(&std_info, e.data, self.random, &target_tai);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::CommitCreds(e) => {
                let std_info = self.build_std_event_info(e.info);
                // update the creds baseline of the task that committed them, so
                // its next event doesn't incorrectly fire a creds_tampered event.
                // track_task created the task, so None is a bug.
                let t = self.table.tasks.get_mut(&TaskKey::from(&e.info.process));
                debug_assert!(t.is_some(), "commit_creds on untracked task");
                if let Some(t) = t {
                    t.expected_creds = e.data.new;
                    t.reported_creds = None;
                }
                let mut e = self.table.processes.commit_creds_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::MmapExec(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e =
                    self.table
                        .processes
                        .mmap_exec_event(&std_info, &e.data, &mut self.sink);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::Mprotect(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.mprotect_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::Connect(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.connect_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::DnsQuery(e) => {
                let std_info = self.build_std_event_info(e.info);
                // force typing here because of RA not detecting it properly
                let responses: Vec<DomainResponse> = match e.data.domain_responses() {
                    Ok(responses) => responses,
                    Err(err) => {
                        debug!(
                            "failed to parse DNS answer over UDP from {:?} ({:?}): {err}",
                            e.data.dst, e.data.error
                        );
                        vec![]
                    }
                };
                let udp = &e.data;
                self.handle_dns_responses(&std_info, udp.socket, udp.src, udp.dst, responses);
            }

            EbpfEvent::TcpChunk(e) => self.handle_tcp_chunk(&e),

            EbpfEvent::SendEntropy(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.send_data_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::InitModule(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.init_module_event(&std_info, &e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::File(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.file_event(&std_info, &e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::Unlink(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.unlink_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::FileRename(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.file_rename_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::BpfProgLoad(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.bpf_prog_load_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::BpfSocketFilter(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self
                    .table
                    .processes
                    .bpf_socket_filter_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::Exit(e) => {
                let std_info = self.build_std_event_info(e.info);
                // exit and exit_group will always reach consumer as they are used
                // to clean up the processes HashMap. So we need to check if we want
                // to display those only now.
                if self.filter.is_enabled(std_info.bpf.etype) {
                    let mut e = self.table.processes.exit_event(&std_info, e.data);
                    self.sink.scan_and_print(&mut e);
                }
                self.exit_cleanup(&std_info);
            }

            EbpfEvent::IoUringSqe(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.io_uring_sqe_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::Error(e) => {
                let std_info = self.build_std_event_info(e.info);
                let mut e = self.table.processes.error_event(&std_info, e.data);
                self.sink.scan_and_print(&mut e);
            }

            EbpfEvent::Hash(e) => {
                let std_info = self.build_std_event_info(e.info);
                self.handle_hash_event(std_info, e.data);
            }

            EbpfEvent::Log(_) => {
                // only panic in debug
                #[cfg(debug_assertions)]
                panic!("log events should be processed earlier")
            }

            EbpfEvent::Start(e) => {
                let std_info = self.build_std_event_info(e.info);
                let se = self.start_event(&std_info);
                self.sink.serialize_print(&se);
            }

            EbpfEvent::Loss(e) => {
                let std_info = self.build_std_event_info(e.info);
                let evt = self.loss_event(&std_info, e.data);
                self.sink.serialize_print(&evt);
            }

            EbpfEvent::ThawProcesses(_) => { /*  just ignore it */ }

            EbpfEvent::UserNsMap(e) => {
                self.sink.caches.cache_user_ns(&e.data.user_ns);
            }
        }
    }
}

#[derive(Debug)]
struct Stats {
    read: u64,
    lost: u64,
    start: time::Instant,
}

impl Stats {
    fn new() -> Self {
        Self {
            read: 0,
            lost: 0,
            start: time::Instant::now(),
        }
    }

    fn update(&mut self, read: u64, lost: u64) {
        if self.is_empty() {
            self.start = time::Instant::now();
        }
        self.read = self.read.wrapping_add(read);
        self.lost = self.lost.wrapping_add(lost);
    }

    fn percent_loss(&self) -> f64 {
        self.lost as f64 * 100.0 / self.total() as f64
    }

    fn eps(&self) -> f64 {
        self.total() as f64
            / (time::Instant::now()
                .duration_since(self.start)
                .as_secs_f64())
    }

    fn total(&self) -> u64 {
        self.read.wrapping_add(self.lost)
    }

    fn is_empty(&self) -> bool {
        self.read == 0 && self.lost == 0
    }
}

/// Events wait in the pipe until they are older than this, so that an event
/// committed late to its perf buffer is still sent in order.
const EVENT_HOLD: Duration = Duration::from_millis(100);

const CONSUMER_QUEUE_SIZE: usize = 512;

/// Number of past timestamps the consumer checks event order against.
#[cfg(debug_assertions)]
const ORDER_CHECK_HISTORY: usize = 30_000;

/// Events waiting to be sent to the consumer, in timestamp order.
#[derive(Default)]
struct EventPipe {
    events: BTreeMap<(u64, u64), EbpfEvent>,
    // only makes keys unique among equal timestamps
    seq: u64,
}

impl EventPipe {
    fn push(&mut self, event: EbpfEvent) {
        self.events
            .insert((event.info().timestamp, self.seq), event);
        self.seq = self.seq.wrapping_add(1);
    }

    fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Pops the oldest event if its timestamp is below `watermark`.
    fn pop_older_than(&mut self, watermark: u64) -> Option<EbpfEvent> {
        let oldest = self.events.first_entry()?;
        if oldest.key().0 >= watermark {
            return None;
        }
        Some(oldest.remove())
    }
}

enum ProducerExit {
    Reload,
    Shutdown,
}

struct EventProducer {
    config: Config,
    // number of the current read pass, reported in events
    batch: u64,
    pipe: EventPipe,
    sender: SyncSender<EbpfEvent>,
    filter: Filter,
    ebpf_stats_map: AyaHashMap<MapData, Type, u64>,
    stats: Stats,
    // lost count at the last loss report
    reported_lost: u64,
    buffers: Vec<PerfEventArrayBuffer<MapData>>,
    agent_evt_info: AgentEventInfo,
    // flag to be set when the producer needs to reload
    reload: bool,
    mnt_namespaces: cache::SharedMntNsCache,
}

const fn optimal_page_count(page_size: usize, max_event_size: usize, n_events: usize) -> usize {
    // Aya's PerfBuffer expects a page_count being a power of two
    // this is something required by the linux kernel
    ((max_event_size * n_events) / page_size).next_power_of_two()
}

impl EventProducer {
    pub fn with_params(
        bpf: &mut Ebpf,
        config: Config,
        sender: SyncSender<EbpfEvent>,
        mnt_namespaces: cache::SharedMntNsCache,
    ) -> anyhow::Result<Self> {
        let filter = (&config).try_into()?;
        let stats_map: AyaHashMap<_, Type, u64> = AyaHashMap::try_from(
            bpf.take_map(bpf_events::KUNAI_STATS_MAP)
                .expect("cannot take KUNAI_STATS_MAP"),
        )
        .map_err(|e| anyhow!("cannot convert KUNAI_STATS_MAP: {e}"))?;

        let mut perf_array = PerfEventArray::try_from(
            bpf.take_map(bpf_events::KUNAI_EVENTS_MAP)
                .expect("cannot take KUNAI_EVENTS_MAP"),
        )
        .map_err(|e| anyhow!("cannot convert KUNAI_EVENTS_MAP: {e}"))?;

        // buffers are opened before programs are attached, eBPF drops
        // events sent to a CPU without buffer
        let page_count = optimal_page_count(
            PAGE_SIZE,
            MAX_BPF_EVENT_SIZE,
            config.max_buffered_events as usize,
        );
        let buffers = online_cpus()
            .map_err(|(path, e)| anyhow!("failed to get online cpus from {path}: {e}"))?
            .into_iter()
            .map(|cpu_id| perf_array.open(cpu_id, Some(page_count)))
            .collect::<Result<Vec<_>, _>>()
            .context("cannot open perf event buffer")?;

        Ok(EventProducer {
            config,
            pipe: EventPipe::default(),
            batch: 0,
            sender,
            filter,
            ebpf_stats_map: stats_map,
            stats: Stats::new(),
            reported_lost: 0,
            buffers,
            agent_evt_info: AgentEventInfo::from_procfs()?,
            reload: false,
            mnt_namespaces,
        })
    }

    // Event ordering is a very important piece as it impacts on-host correlations.
    // Additionaly it is very useful as it guarantees events are printed/piped into
    // other tools in the damn good order.
    fn send_events_older_than(&mut self, watermark: u64) -> anyhow::Result<()> {
        while let Some(event) = self.pipe.pop_older_than(watermark) {
            self.send_event(event)?;
        }
        Ok(())
    }

    fn send_event(&self, event: EbpfEvent) -> anyhow::Result<()> {
        self.sender
            .send(event)
            .map_err(|_| anyhow!("event consumer stopped"))
    }

    /// Opens the mount namespace of an event as soon as it is read: a busy
    /// consumer may handle it after the namespace's last process exited.
    fn cache_namespace(&self, i: &bpf_events::EventInfo) {
        // the consumer doesn't track exiting processes either
        if matches!(i.etype, Type::Exit | Type::ExitGroup) {
            return;
        }
        let Some(ns) = EventConsumer::mnt_ns_from_task(&i.process) else {
            return;
        };
        // tracking holds the namespace, and so its inode number, until the
        // consumer handles the process exit, which comes after this event
        let pid = i.process.pid;
        let track = Some(ProcKey::from(&i.process));
        let res = self
            .mnt_namespaces
            .lock()
            .expect(cache::MNT_NS_LOCK_POISONED)
            .cache(pid, ns, track);
        if let Err(e) = res {
            debug!("failed to cache namespace pid={pid} ns={ns}: {e}");
        }
    }

    /// Set event batch number then pipe event
    fn pipe_event(&mut self, mut event: EbpfEvent) {
        event.set_batch(self.batch);
        self.pipe.push(event);
    }

    /// function used to pre-process some targetted events where time is critical and for which
    /// processing can be done in EventReader
    /// this function must return true if main processing loop has to pass to the next event
    /// after the call.
    fn process_time_critical(&mut self, e: &mut EbpfEvent) -> bool {
        match e {
            EbpfEvent::BpfProgLoad(e) => {
                // dumping eBPF program from userland
                match util::bpf::bpf_dump_xlated_by_id_and_tag(e.data.id, e.data.tag) {
                    Ok(insns) => {
                        let h = bpf_events::ProgHashes {
                            md5: md5_data(insns.as_slice()).try_into().unwrap(),
                            sha1: sha1_data(insns.as_slice()).try_into().unwrap(),
                            sha256: sha256_data(insns.as_slice()).try_into().unwrap(),
                            sha512: sha512_data(insns.as_slice()).try_into().unwrap(),
                            size: insns.len(),
                        };

                        e.data.hashes = BpfOption::Some(h);
                    }

                    Err(err) => {
                        if err.is_io_error_not_found() {
                            // It may happen that we do not manage to get program's metadata. This happens
                            // when programs gets loaded and very quickly unloaded. It seems a common
                            // practice to load a few eBPF instructions (Aya, Docker ...) to test eBPF features.
                            warn!(
                                "couldn't retrieve bpf program's metadata for event={}, it \
                                 probably got unloaded too quickly",
                                e.info.uuid.into_uuid().as_hyphenated()
                            );
                        } else {
                            error!(
                                "failed to retrieve bpf_prog instructions for event={}: {}",
                                e.info.uuid.into_uuid().as_hyphenated(),
                                err
                            );
                        }
                    }
                }
            }

            EbpfEvent::Log(e) => {
                match e.data.level {
                    bpf_events::log::Level::Info => info!("{}", e),
                    bpf_events::log::Level::Warn => warn!("{}", e),
                    bpf_events::log::Level::Error => error!("{}", e),
                }
                // we don't need to process such event further
                return true;
            }

            EbpfEvent::ThawProcesses(_) => {
                debug!("received thaw_processes event");
                self.reload = true;
                // we don't need to process such event further
                return true;
            }

            _ => {}
        }

        false
    }

    /// this method pass through some events directly to the event processor
    /// only events that can be processed asynchronously should be passed through
    fn pass_through_events(&self, e: &EbpfEvent) -> anyhow::Result<()> {
        match e {
            EbpfEvent::Execve(e) => {
                for e in bpf_events::HashEvent::all_from_execve(e) {
                    self.send_event(EbpfEvent::from(e))?;
                }
            }

            EbpfEvent::MmapExec(e) => {
                self.send_event(bpf_events::HashEvent::new(e.info, e.data.filename).into())?;
            }

            _ => {}
        }
        Ok(())
    }

    /// Reads events until a shutdown signal, a write to `stop` or a reload
    /// request, then sends every event left in the pipe.
    fn run(mut self, stop: EventFd) -> anyhow::Result<ProducerExit> {
        let signalfd = signals::SignalFd::new().context("failed to open signalfd")?;
        // we sleep until new events or a stop request
        let mut poll_fds: Vec<libc::pollfd> = self
            .buffers
            .iter()
            .map(|buffer| buffer.as_raw_fd())
            .chain([signalfd.as_raw_fd(), stop.as_raw_fd()])
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let hold_ns = EVENT_HOLD.as_nanos() as u64;
        let max_read = self.buffers.len() * self.config.max_buffered_events as usize;
        let mut read = Vec::with_capacity(max_read);
        let mut has_signal = false;
        let mut is_stopped = false;

        loop {
            // every buffer is read after this time, so the pipe holds every
            // event older than it, unless the event took more than the hold
            // to reach its buffer
            let read_start = ktime_get_ns()?;
            self.read_buffers(&mut read)?;
            read.shrink_to(max_read);
            if has_signal || is_stopped || self.reload {
                break;
            }
            self.send_events_older_than(read_start.saturating_sub(hold_ns))?;

            let timeout_ms = if self.pipe.is_empty() {
                poll::NO_TIMEOUT
            } else {
                EVENT_HOLD.as_millis() as c_int
            };
            poll::wait_readable(&mut poll_fds, timeout_ms)?;
            has_signal = signalfd.take()?;
            is_stopped = stop.take()?;
        }

        // a signal pending during a reload wins over the reload
        let has_signal = has_signal || signalfd.take()?;
        if has_signal {
            // a second signal kills us, even if the flush below blocks
            signals::unblock_shutdown_signals()?;
        }
        self.send_events_older_than(u64::MAX)?;

        if self.reload && !has_signal {
            return Ok(ProducerExit::Reload);
        }
        Ok(ProducerExit::Shutdown)
    }

    /// Reads every buffer, not only the ready ones: ordering relies on all of
    /// them being read after the pass started.
    fn read_buffers(&mut self, read: &mut Vec<EbpfEvent>) -> anyhow::Result<()> {
        let mut read_count = 0u64;
        let mut lost_count = 0u64;

        // events are copied out before being processed, as aya frees buffer
        // space only once for_each returns
        for buffer in self.buffers.iter_mut() {
            if !buffer.readable() {
                continue;
            }
            buffer.for_each(|event| match event {
                aya::maps::perf::PerfEvent::Sample { head, tail } => {
                    if let Ok(evt) = EbpfEvent::from_sample(head, tail)
                        .inspect_err(|e| error!("failed at decoding ebpf event: {e}"))
                    {
                        read.push(evt);
                    }
                    read_count += 1;
                }
                aya::maps::perf::PerfEvent::Lost { count } => {
                    lost_count += count;
                }
            });
        }

        if read_count > 0 || lost_count > 0 {
            self.stats.update(read_count, lost_count);
            self.report_loss();
        }

        for evt in read.drain(..) {
            self.handle_read_event(evt)?;
        }
        self.batch += 1;
        Ok(())
    }

    fn handle_read_event(&mut self, mut evt: EbpfEvent) -> anyhow::Result<()> {
        evt.set_batch(self.batch);

        // verify that we filter properly kunai events in eBPF
        // eBPF logs are not filtered and may come from kunai
        debug_assert!(
            evt.info().etype == Type::Log || evt.info().process.tgid as u32 != process::id(),
            "kunai event should not reach userland"
        );

        // pre-processing events
        // we eventually change event type in this function
        // example: Execve -> ExecveScript if necessary
        // when the function returns true event doesn't need to go further
        if self.process_time_critical(&mut evt) {
            return Ok(());
        }

        // before anything waiting on the consumer
        self.cache_namespace(evt.info());

        // passing through some events directly to the consumer
        // this is mostly usefull for correlation purposes
        self.pass_through_events(&evt)?;

        // we must get the event type here because we eventually changed it
        let etype = evt.info().etype;

        // filtering out unwanted events but let Execve/Clone go as those are used
        // for correlation on consumer side.
        if self.filter.is_disabled(etype)
            && !matches!(
                etype,
                Type::Execve
                | Type::ExecveScript
                | Type::Clone
                // exit and exit_group are used to cleanup hashmap
                | Type::Exit
                | Type::ExitGroup
            )
        {
            return Ok(());
        }

        self.pipe.push(evt);
        Ok(())
    }

    /// Logs and pipes a loss event when events were lost since the last report.
    fn report_loss(&mut self) {
        let stats = &self.stats;
        if stats.lost <= self.reported_lost {
            return;
        }

        // easy way to create a top most frequent
        let mut tree = BTreeMap::new();
        for ty in Type::variants() {
            if ty.is_configurable() {
                tree.insert(self.ebpf_stats_map.get(&ty, 0).unwrap_or_default(), ty);
            }
        }
        // take top 5 most frequent events
        let top = tree
            .iter()
            .rev()
            .take(5)
            .map(|(c, t)| format!("{t}={c}"))
            .collect::<Vec<String>>()
            .join(", ");

        error!(
            "some events have been lost in the way from kernel read={} lost={} loss-ratio={:.2}% \
             eps={:.2}: consider event filtering out and/or increase the number of buffered \
             events in configuration. Filtering hints, most frequent events: {top} ",
            stats.read,
            stats.lost,
            stats.percent_loss(),
            stats.eps()
        );
        self.reported_lost = stats.lost;

        // we pipe a data loss event to bubble up info in kunai logs
        if let Ok(loss_evt) = self
            .agent_evt_info
            .new_event_with_data(
                Type::Loss,
                bpf_events::LossData {
                    read: stats.read,
                    lost: stats.lost,
                    eps: stats.eps(),
                },
            )
            .inspect_err(|e| error!("failed to create data loss event: {e}"))
        {
            self.pipe_event(EbpfEvent::from(loss_evt));
        }
    }
}

const ABOUT_KUNAI: &str = r#"
     ▲
    / \
   / | \
  /  |  \   Kunai is a multi-purpose security monitoring tool for Linux systems.
 / _ | _ \
 \   |   /
  \  |  /  This software is licensed under the GNU General Public License version 3.0 (GPL-3.0).
   \   /   You are free to use, modify, and distribute this software under the terms of
    |-|    the GPL-3.0 license. For more details, please refer to the full text of the
    |\|    license at: https://www.gnu.org/licenses/gpl-3.0.html
    |\|
    |\|
    |-|
   /   \
   \___/"#;
const DEFAULT_FILENAME: &str = "kunai";
const DEFAULT_CONFIG_DIR: &str = "/etc/kunai/";
const DEFAULT_INSTALL_DIR: &str = "/usr/bin";
const DEFAULT_LOG_DIR: &str = "/var/log/kunai";
const DEFAULT_UNIT_NAME: &str = "00-kunai";

fn default_unit_path() -> PathBuf {
    PathBuf::from("/lib/systemd/system").join(format!("{DEFAULT_UNIT_NAME}.service"))
}

#[derive(Parser)]
#[command(author, version, about = ABOUT_KUNAI, long_about = None)]
struct Cli {
    /// Enable debugging
    #[arg(short, long)]
    debug: bool,

    /// Silents out debug, info, error logging.
    #[arg(short, long)]
    silent: bool,

    /// Set verbosity level, repeat option for more verbosity.
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Specify a kunai command (if any)
    #[clap(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Parser)]
struct ReplayOpt {
    /// Specify a configuration file to use. Command line options supersede the ones specified in the configuration file.
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Prints all events
    #[arg(long)]
    all: bool,

    /// Benchmark scanning engine
    #[arg(long)]
    bench: bool,

    /// Detection/filtering rule file or directory. Directories are scanned for files with
    /// extensions: .kun, .kunai, .gen, .gene. Supersedes configuration file.
    #[arg(short, long, value_name = "FILE|DIR")]
    rules: Option<Vec<PathBuf>>,

    /// File or directory containing IoC definitions (json line format). Directories are scanned
    /// for files with extension: .ioc. Supersedes configuration file.
    #[arg(short, long, value_name = "FILE|DIR")]
    iocs: Option<Vec<PathBuf>>,

    /// Minimal severity required to show detection
    #[arg(long, short = 's')]
    min_severity: Option<u8>,

    log_files: Vec<String>,
}

impl TryFrom<ReplayOpt> for Config {
    type Error = anyhow::Error;
    fn try_from(opt: ReplayOpt) -> Result<Self, Self::Error> {
        let mut conf = Self::default();

        if let Some(conf_file) = opt.config {
            conf = serde_yaml::from_str(&std::fs::read_to_string(conf_file)?)?;
        }

        // command line supersedes configuration

        // supersedes configuration
        if let Some(rules) = opt.rules {
            conf.scanner.rules = rules;
        }

        // supersedes configuration
        if let Some(iocs) = opt.iocs {
            conf.scanner.iocs = iocs;
        }

        // supersedes configuration
        if let Some(min_severity) = opt.min_severity {
            conf.scanner.min_severity = min_severity;
        }

        Ok(conf)
    }
}

#[derive(Debug, Parser, Clone)]
struct TestOpt {
    /// Paths to the rules we want to test
    #[arg(short, long, value_name = "PATH")]
    rules: Option<Vec<PathBuf>>,

    /// Paths to a test directory
    #[arg(short, long, value_name = "DIR")]
    test_dir: Vec<String>,

    /// Paths to files containing baseline activity logs
    #[arg(short, long, value_name = "PATH")]
    baseline: Vec<String>,

    /// The minimum severity a rule must have to trigger false-positive
    /// when running on baseline
    #[arg(short, long, default_value_t = 6)]
    min_severity_fp: u8,
}

impl From<TestOpt> for Config {
    fn from(opt: TestOpt) -> Self {
        let mut conf = Self::default();

        // supersedes configuration
        if let Some(rules) = opt.rules {
            conf.scanner.rules = rules;
        }

        conf
    }
}

#[derive(Debug, Parser)]
struct RunOpt {
    /// Specify a configuration file to use. Command line options supersede the ones specified in the configuration file.
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Harden Kunai at runtime by preventing process tampering attempts.
    /// If Kunai is run as a service, the only way to stop it may be
    /// to disable the service and then reboot the machine.
    #[arg(long)]
    harden: bool,

    /// Force Kunai eBPF probes loading by bypassing any panic due to load failure.
    #[arg(long)]
    force_load: bool,

    /// Exclude events by name (comma separated).
    #[arg(long)]
    exclude: Option<String>,

    /// Include events by name (comma separated). Supersedes any exclude filter.
    #[arg(long)]
    include: Option<String>,

    /// Increase the size of the buffer shared between eBPF probes and userland.
    #[arg(long)]
    max_buffered_events: Option<u16>,

    /// Set a maximum number of events per seconds and per CPU for file system events
    #[arg(long)]
    max_eps_fs: Option<u64>,

    /// Minimum amount of data sent to trigger a send_data event,
    /// set it to 0 to get all send_data events.
    #[arg(long)]
    send_data_min_len: Option<u64>,

    /// Detection/filtering rule file or directory. Directories are scanned for files with
    /// extensions: .kun, .kunai, .gen, .gene. Supersedes configuration file.
    #[arg(short, long, value_name = "FILE|DIR")]
    rules: Option<Vec<PathBuf>>,

    /// File or directory containing IoC definitions (json line format). Directories are scanned
    /// for files with extension: .ioc. Supersedes configuration file.
    #[arg(short, long, value_name = "FILE|DIR")]
    iocs: Option<Vec<PathBuf>>,

    /// Yara rule file or directory. Directories are scanned for files with extensions: .yar, .yara.
    /// Supersedes configuration file.
    #[arg(short, long, value_name = "FILE|DIR")]
    yara: Option<Vec<PathBuf>>,

    /// Minimal severity required to show detection
    #[arg(long)]
    min_severity: Option<u8>,
}

impl TryFrom<RunOpt> for Config {
    type Error = anyhow::Error;
    fn try_from(opt: RunOpt) -> Result<Self, Self::Error> {
        let mut conf = Self::default();

        if let Some(conf_file) = opt.config {
            conf = serde_yaml::from_str(&std::fs::read_to_string(conf_file)?)?;
        }

        // supersedes configuration
        if let Some(rules) = opt.rules {
            conf.scanner.rules = rules;
        }

        // supersedes configuration
        if let Some(iocs) = opt.iocs {
            conf.scanner.iocs = iocs;
        }

        // supersedes configuration
        if let Some(yara_rules) = opt.yara {
            conf.scanner.yara = yara_rules;
        }

        // supersedes configuration if true
        if opt.harden {
            conf.harden = opt.harden
        }

        // supersedes configuration if true
        if opt.force_load {
            conf.force_load = opt.force_load
        }

        // we want to increase max_buffered_events
        if let Some(max_buffered_events) = opt.max_buffered_events {
            conf.max_buffered_events = max_buffered_events;
        }

        // we want to increase max_buffered_events
        if let Some(max_eps_io) = opt.max_eps_fs {
            conf.max_eps_fs = Some(max_eps_io);
        }

        // supersedes configuration
        if let Some(min_severity) = opt.min_severity {
            conf.scanner.min_severity = min_severity
        }

        // we configure min len for send_data events
        conf.send_data_min_len = opt.send_data_min_len;

        // we exclude events
        if let Some(exclude) = opt.exclude {
            let exclude: Vec<&str> = exclude.split(',').collect();
            if exclude.contains(&"all") {
                conf.disable_all()
            } else {
                for exc in exclude {
                    if let Some((_, e)) = conf.events.iter_mut().find(|(ty, _)| ty.as_str() == exc)
                    {
                        e.disable()
                    }
                }
            }
        }

        // we include events
        if let Some(include) = opt.include {
            let include: Vec<&str> = include.split(',').collect();
            if include.contains(&"all") {
                conf.enable_all()
            } else {
                for inc in include {
                    if let Some((_, e)) = conf.events.iter_mut().find(|(ty, _)| ty.as_str() == inc)
                    {
                        e.enable()
                    }
                }
            }
        }
        Ok(conf)
    }
}

#[derive(Debug, Args)]
struct ConfigOpt {
    /// Dump a default configuration on the terminal
    #[arg(long, exclusive = true)]
    dump: bool,

    /// List the available remediation actions supported
    #[arg(long, exclusive = true)]
    list_actions: bool,

    /// List available events
    #[arg(long, exclusive = true)]
    list_events: bool,

    /// Path to the configuration file
    #[arg(long, exclusive = true)]
    validate: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct InstallOpt {
    /// Install in harden mode. First verify that
    /// /sys/kernel/security/lsm contains bpf
    #[arg(long)]
    harden: bool,

    /// Set a custom installation directory
    #[arg(long, default_value_os_t = PathBuf::from(DEFAULT_INSTALL_DIR))]
    install_dir: PathBuf,

    /// Log file where kunai logs will be written
    #[arg(long, default_value_os_t = PathBuf::from(DEFAULT_LOG_DIR).join("events.log"))]
    log_file: PathBuf,

    /// Where to write the configuration file. Any intermediate directory
    /// will be created if needed.
    #[arg(long, default_value_os_t = PathBuf::from(DEFAULT_CONFIG_DIR).join("config.yaml"))]
    config: PathBuf,

    /// Make a systemd unit installation
    #[arg(long)]
    systemd: bool,

    /// Install a systemd unit but do not enable it
    #[arg(short, long = "systemd-unit", default_value_os_t = default_unit_path())]
    unit: PathBuf,

    /// Enable Kunai unit (kunai will start at boot)
    #[arg(long)]
    enable_unit: bool,

    /// Overwrite existing files
    #[arg(short, long)]
    force: bool,
}

#[derive(Debug, Args)]
struct UninstallOpt {
    /// Path to the installed kunai binary
    #[arg(long, default_value_os_t = PathBuf::from(DEFAULT_INSTALL_DIR).join(DEFAULT_FILENAME))]
    bin: PathBuf,

    /// Directory containing kunai configuration files
    #[arg(long, default_value_os_t = PathBuf::from(DEFAULT_CONFIG_DIR))]
    config_dir: PathBuf,

    /// Directory containing kunai log files
    #[arg(long, default_value_os_t = PathBuf::from(DEFAULT_LOG_DIR))]
    log_dir: PathBuf,

    /// Path to the installed systemd service unit file
    #[arg(short, long = "systemd-unit", default_value_os_t = default_unit_path())]
    unit: PathBuf,

    /// Remove all kunai files including configuration and logs
    #[arg(long)]
    all: bool,

    /// Skip confirmation prompt before uninstallation
    #[arg(short, long)]
    force: bool,
}

#[derive(Debug, Args)]
struct LogsOpt {
    /// Path to the configuration file
    #[arg(short, long, default_value_t = String::from("/etc/kunai/config.yaml"))]
    config: String,

    /// Path to the log file to open. The path must point to the plain-text
    /// log file, not to one of the archives.
    #[arg(short, long, conflicts_with = "config")]
    log_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Install Kunai on the system
    Install(InstallOpt),
    /// Uninstall Kunai from the system
    /// Note: Default behaviour only removes the binary and service. Logs and configuration files are preserved.
    Uninstall(UninstallOpt),
    /// Run kunai with custom options
    Run(RunOpt),
    /// Replay logs into detection / filtering engine (useful to test rules and IoC based detection).
    /// Rule actions are not executed.
    Replay(ReplayOpt),
    /// Test kunai detection rules
    Test(TestOpt),
    /// Dump a default configuration
    Config(ConfigOpt),
    /// Easy way to show Kunai logs. This will work only with a configuration file and with an output
    /// file being configured.
    Logs(LogsOpt),
}

fn time_it<F: FnMut()>(mut f: F) -> Duration {
    let start_time = std::time::Instant::now();
    f();
    let end_time = std::time::Instant::now();
    end_time - start_time
}

// Enum used to deserialize and process events for
// replay and test commands.
enum ReplayEvent {
    Execve(UserEvent<'static, ExecveData<'static>>),
    Clone(UserEvent<'static, CloneData<'static>>),
    Prctl(UserEvent<'static, PrctlData<'static>>),
    Kill(UserEvent<'static, KillData<'static>>),
    Ptrace(UserEvent<'static, PtraceData<'static>>),
    CommitCreds(UserEvent<'static, CommitCredsData<'static>>),
    CredsTampered(UserEvent<'static, CredsTamperedData<'static>>),
    MmapExec(UserEvent<'static, MmapExecData<'static>>),
    MprotectExec(UserEvent<'static, MprotectData<'static>>),
    Connect(UserEvent<'static, ConnectData<'static>>),
    DnsQuery(UserEvent<'static, DnsQueryData<'static>>),
    SendData(UserEvent<'static, SendDataData<'static>>),
    InitModule(UserEvent<'static, InitModuleData<'static>>),
    File(UserEvent<'static, FileData<'static>>),
    FileUnlink(UserEvent<'static, UnlinkData<'static>>),
    FileRename(UserEvent<'static, FileRenameData<'static>>),
    BpfProgLoad(UserEvent<'static, BpfProgLoadData<'static>>),
    BpfSocketFilter(UserEvent<'static, BpfSocketFilterData<'static>>),
    Exit(UserEvent<'static, ExitData<'static>>),
    IoUringSqe(UserEvent<'static, IoUringSqeData<'static>>),
    FileScan(UserEvent<'static, FileScanData>),
    Error(UserEvent<'static, ErrorData<'static>>),
    #[allow(dead_code)]
    Start(UserEvent<'static, StartData>),
    #[allow(dead_code)]
    Loss(UserEvent<'static, LossData>),
}

impl ReplayEvent {
    #[inline]
    fn scan(&mut self, c: &mut EventConsumer) -> ScanResult {
        match self {
            Self::Execve(u) => c.sink.scan(u),
            Self::Clone(u) => c.sink.scan(u),
            Self::Prctl(u) => c.sink.scan(u),
            Self::Kill(u) => c.sink.scan(u),
            Self::Ptrace(u) => c.sink.scan(u),
            Self::CommitCreds(u) => c.sink.scan(u),
            Self::CredsTampered(u) => c.sink.scan(u),
            Self::MmapExec(u) => c.sink.scan(u),
            Self::MprotectExec(u) => c.sink.scan(u),
            Self::Connect(u) => c.sink.scan(u),
            Self::DnsQuery(u) => c.sink.scan(u),
            Self::SendData(u) => c.sink.scan(u),
            Self::InitModule(u) => c.sink.scan(u),
            Self::File(u) => c.sink.scan(u),
            Self::FileUnlink(u) => c.sink.scan(u),
            Self::FileRename(u) => c.sink.scan(u),
            Self::BpfProgLoad(u) => c.sink.scan(u),
            Self::BpfSocketFilter(u) => c.sink.scan(u),
            Self::Exit(u) => c.sink.scan(u),
            Self::IoUringSqe(u) => c.sink.scan(u),
            Self::FileScan(u) => c.sink.scan(u),
            Self::Error(u) => c.sink.scan(u),
            // not scannable events
            Self::Start(_) | Self::Loss(_) => ScanResult::default(),
        }
    }

    #[inline]
    fn scan_and_print(&mut self, c: &mut EventConsumer) -> bool {
        match self {
            Self::Execve(u) => c.sink.scan_and_print(u),
            Self::Clone(u) => c.sink.scan_and_print(u),
            Self::Prctl(u) => c.sink.scan_and_print(u),
            Self::Kill(u) => c.sink.scan_and_print(u),
            Self::Ptrace(u) => c.sink.scan_and_print(u),
            Self::CommitCreds(u) => c.sink.scan_and_print(u),
            Self::CredsTampered(u) => c.sink.scan_and_print(u),
            Self::MmapExec(u) => c.sink.scan_and_print(u),
            Self::MprotectExec(u) => c.sink.scan_and_print(u),
            Self::Connect(u) => c.sink.scan_and_print(u),
            Self::DnsQuery(u) => c.sink.scan_and_print(u),
            Self::SendData(u) => c.sink.scan_and_print(u),
            Self::InitModule(u) => c.sink.scan_and_print(u),
            Self::File(u) => c.sink.scan_and_print(u),
            Self::FileUnlink(u) => c.sink.scan_and_print(u),
            Self::FileRename(u) => c.sink.scan_and_print(u),
            Self::BpfProgLoad(u) => c.sink.scan_and_print(u),
            Self::BpfSocketFilter(u) => c.sink.scan_and_print(u),
            Self::Exit(u) => c.sink.scan_and_print(u),
            Self::IoUringSqe(u) => c.sink.scan_and_print(u),
            Self::FileScan(u) => c.sink.scan_and_print(u),
            Self::Error(u) => c.sink.scan_and_print(u),
            // not scannable events
            Self::Start(_) | Self::Loss(_) => false,
        }
    }
}

impl TryFrom<serde_json::Value> for ReplayEvent {
    type Error = anyhow::Error;

    fn try_from(value: serde_json::Value) -> Result<Self, anyhow::Error> {
        let name = value
            .get("info")
            .and_then(|info| info.get("event"))
            .and_then(|event| event.get("name"))
            .and_then(|name| name.as_str())
            .ok_or_else(|| anyhow!("failed to deserialize event"))?;

        macro_rules! event_enum {
            ($from:ty, $into:expr) => {{
                let name = String::from(name);
                let e = serde_json::from_value::<UserEvent<$from>>(value)
                    .map_err(|e| anyhow!("failed to deserialize event {name}: {e}"))?;

                Ok($into(e))
            }};
        }

        let t = Type::from_str(name).map_err(|e| anyhow!("{e}"))?;

        // exhaustive pattern matching so that we don't miss new events
        match t {
            Type::Execve | Type::ExecveScript => event_enum!(ExecveData, ReplayEvent::Execve),
            Type::Clone => event_enum!(CloneData, ReplayEvent::Clone),
            Type::Prctl => event_enum!(PrctlData, ReplayEvent::Prctl),
            Type::Kill => event_enum!(KillData, ReplayEvent::Kill),
            Type::Ptrace => event_enum!(PtraceData, ReplayEvent::Ptrace),
            Type::CommitCreds => event_enum!(CommitCredsData, ReplayEvent::CommitCreds),
            Type::CredsTampered => event_enum!(CredsTamperedData, ReplayEvent::CredsTampered),
            Type::MmapExec => event_enum!(MmapExecData, ReplayEvent::MmapExec),
            Type::MprotectExec => event_enum!(MprotectData, ReplayEvent::MprotectExec),
            Type::Connect => event_enum!(ConnectData, ReplayEvent::Connect),
            Type::DnsQuery => event_enum!(DnsQueryData, ReplayEvent::DnsQuery),
            Type::SendData => event_enum!(SendDataData, ReplayEvent::SendData),
            Type::InitModule => event_enum!(InitModuleData, ReplayEvent::InitModule),
            Type::WriteConfig
            | Type::Write
            | Type::ReadConfig
            | Type::Read
            | Type::WriteClose
            | Type::FileCreate => {
                event_enum!(FileData, ReplayEvent::File)
            }
            Type::FileUnlink => event_enum!(UnlinkData, ReplayEvent::FileUnlink),
            Type::FileRename => event_enum!(FileRenameData, ReplayEvent::FileRename),
            Type::BpfProgLoad => event_enum!(BpfProgLoadData, ReplayEvent::BpfProgLoad),
            Type::BpfSocketFilter => {
                event_enum!(BpfSocketFilterData, ReplayEvent::BpfSocketFilter)
            }
            Type::Exit | Type::ExitGroup => event_enum!(ExitData, ReplayEvent::Exit),
            Type::IoUringSqe => event_enum!(IoUringSqeData, ReplayEvent::IoUringSqe),
            Type::FileScan => event_enum!(FileScanData, ReplayEvent::FileScan),
            Type::Error => event_enum!(ErrorData, ReplayEvent::Error),
            Type::Start => event_enum!(StartData, ReplayEvent::Start),
            Type::Loss => event_enum!(LossData, ReplayEvent::Loss),

            // internal types
            Type::Unknown
            | Type::CacheHash
            | Type::Log
            | Type::EndConfigurable
            | Type::ThawProcesses
            | Type::UserNsMap
            | Type::TcpChunk
            | Type::Max => Err(anyhow!("event type={t} not handled")),
        }
    }
}

impl Command {
    fn test(o: TestOpt) -> anyhow::Result<()> {
        let conf = Config::from(o.clone());
        let mut c = EventConsumer::with_config(conf.stdout_output())?;
        let mut baselined = false;

        // we then test on baseline
        let wo = WalkOptions::new()
            .files()
            .extension("json")
            .extension("jsonl")
            // supports for gzipped content
            .ends_with(".json.gz")
            .ends_with(".jsonl.gz");

        let mut rule_names = c
            .sink
            .engine
            .compiled_rules()
            .iter()
            .filter(|r| r.is_detection() | r.is_filter())
            .map(|r| {
                (
                    String::from(r.name()),
                    (r.clone(), Ok::<_, anyhow::Error>(())),
                )
            })
            .collect::<HashMap<String, (CompiledRule, Result<(), anyhow::Error>)>>();

        let mut res = Ok(());

        // loop testing rules on test files
        for (rule_name, (rule, rule_res)) in rule_names.iter_mut() {
            // test the rule on a test file
            for tp in o.test_dir.iter().map(PathBuf::from) {
                // the test file must be named $RULE_NAME.json
                let test_file = tp.join(format!("{}.json", rule_name));

                if test_file.is_file() {
                    let reader = std::io::BufReader::new(Input::from_file(
                        fs::File::open(test_file)
                            .map_err(|e| anyhow!("failed to open test file: {e}"))?,
                    ));

                    let mut de = serde_json::Deserializer::from_reader(reader);

                    while let Ok(v) = serde_json::Value::deserialize(&mut de) {
                        let mut e = ReplayEvent::try_from(v.clone())?;
                        let sr = e.scan(&mut c);
                        if rule.is_detection() && !sr.contains_detection(rule_name) {
                            debug!(
                                "false negative for detection rule={} on event={v}",
                                rule_name
                            );
                            *rule_res = Err(anyhow!("detection rule has false negatives"));
                        }
                        if rule.is_filter() && !sr.contains_filter(rule.name()) {
                            debug!("false negative for filter rule={} on event={v}", rule_name);
                            *rule_res = Err(anyhow!("filter rule has false negatives"));
                        }
                    }
                } else {
                    *rule_res = Err(anyhow!("rule is untested"))
                }
            }
        }

        // we test the rules against baseline
        for tp in o.baseline.iter() {
            for f in wo.clone().walk(tp) {
                let bf = f.map_err(|e| anyhow!("failed to list baseline file: {e}"))?;

                let file = fs::File::open(&bf)
                    .map_err(|e| anyhow!("failed to open baseline file: {e}"))?;

                // we handle compressed files
                let input = {
                    if bf.extension() == Some(OsStr::new("gz")) {
                        Input::from_gzip_file(file)
                    } else {
                        Input::from_file(file)
                    }
                };

                let reader = std::io::BufReader::new(input);

                let mut de = serde_json::Deserializer::from_reader(reader);

                debug!("reading baseline file: {}", bf.to_string_lossy());

                while let Ok(v) = serde_json::Value::deserialize(&mut de) {
                    let mut e = ReplayEvent::try_from(v.clone())?;

                    let sr = e.scan(&mut c);
                    for (rule_name, (rule, rule_res)) in rule_names.iter_mut() {
                        if rule.severity() >= o.min_severity_fp && sr.contains_detection(rule_name)
                        {
                            debug!("false positive for rule={} on event={v}", rule_name);
                            *rule_res = Err(anyhow!("rule has false positives"));
                        }
                    }
                }

                baselined = true;
            }
        }

        // printing out rule testing output
        rule_names
            .iter()
            .for_each(|(rule_name, (_, rule_res))| match rule_res {
                Ok(_) => info!("rule={rule_name} test successful"),
                Err(e) => {
                    error!("rule={rule_name} {e}");
                    res = Err(anyhow!("test failure"))
                }
            });

        if !baselined {
            warn!("rules were not tested against any baseline")
        }

        res
    }

    fn replay(o: ReplayOpt) -> anyhow::Result<()> {
        let bench = o.bench;
        let all = o.all;
        let log_files = o.log_files.clone();
        let conf: Config = o.try_into()?;
        let mut kunai_scan_time = Duration::new(0, 0);
        let mut data_size = ByteSize::from_bytes(0);

        let mut c = EventConsumer::with_config(conf.stdout_output())?;
        c.sink.actions_enabled = false;
        for f in log_files {
            let reader = if f == "-" {
                std::io::BufReader::new(Input::from_stdin())
            } else {
                std::io::BufReader::new(Input::from_file(fs::File::open(f)?))
            };

            let mut de = serde_json::Deserializer::from_reader(reader);

            while let Ok(mut v) = serde_json::Value::deserialize(&mut de) {
                // we need to know the size of the data we scan to compute throughput
                if bench {
                    data_size += ByteSize::from_bytes(serde_json::to_string(&v)?.len() as u64);
                }

                // we remove any prior filter/detection sections
                if let serde_json::Value::Object(map) = &mut v {
                    map.remove("filter");
                    map.remove("detection");
                };

                let mut e = ReplayEvent::try_from(v.clone())?;
                if bench {
                    kunai_scan_time += time_it(|| {
                        let _ = e.scan(&mut c);
                    });
                } else if !e.scan_and_print(&mut c) && all {
                    println!("{v}");
                }
            }
        }

        if bench {
            let throughput = ByteSize::from_bytes(
                (data_size.in_bytes() as f64 / kunai_scan_time.as_secs_f64()) as u64,
            );
            println!("scan duration: {kunai_scan_time:?}");
            println!("scan throughput: {throughput}/s");
        }

        Ok(())
    }

    fn inner_run(opt_ro: Option<RunOpt>, vll: VerifierLogLevel) -> anyhow::Result<()> {
        // before spawning any thread, as threads inherit it: a shutdown signal
        // delivered to a thread not blocking it would kill us without flushing
        // the output. Only the reader takes signals, so while none runs
        // (startup, reload) or main still loads programs after the reader
        // left, Ctrl-C waits and a second one can't kill us.
        signals::block_shutdown_signals().context("failed to block shutdown signals")?;

        let current_kernel = Utsname::kernel_version()?;

        let conf: Config = match opt_ro {
            Some(ro) => ro.try_into()?,
            None => Config::default(),
        };

        // we set RLIMIT_MEMLOCK programmatically otherwise kunai fails at starting
        // as a service on old kernels, even though securityfs has been set properly.
        // This is very likely because securityfs isn't mounted yet when kunai starts
        let mut rlimit =
            getrlimit(RLIMIT_MEMLOCK).map_err(|e| anyhow!("failed to get RLIMIT_MEMLOCK: {e}"))?;
        rlimit.rlim_cur = RLIM_INFINITY;
        rlimit.rlim_max = RLIM_INFINITY;
        setrlimit(RLIMIT_MEMLOCK, rlimit)
            .map_err(|e| anyhow!("failed to set RLIMIT_MEMLOCK: {e}"))?;

        // checks on harden mode
        if conf.harden {
            if current_kernel < kernel!(5, 7, 0) {
                return Err(anyhow!(
                    "harden mode is not supported for kernels below 5.7.0"
                ));
            }

            if current_kernel >= kernel!(5, 7, 0) && !is_bpf_lsm_enabled()? {
                return Err(anyhow!(
                    "trying to run in harden mode but BPF LSM is not enabled"
                ));
            }
        }

        let (sender, receiver) = mpsc::sync_channel::<EbpfEvent>(CONSUMER_QUEUE_SIZE);

        let cons = EventConsumer::with_config(conf.clone())?;
        let mnt_namespaces = cons.sink.caches.mnt_namespaces();
        let consumer = thread::Builder::new()
            .name("kunai-consumer".into())
            .spawn(move || Self::consume(cons, receiver))?;

        info!("Waiting for Ctrl-C...");
        let res = Self::produce(&conf, current_kernel, vll, &sender, &mnt_namespaces);

        // the consumer stops once it has handled every event sent
        drop(sender);
        // a shutdown signal now kills us, even if the consumer is stuck
        signals::unblock_shutdown_signals().context("failed to unblock shutdown signals")?;
        consumer
            .join()
            .map_err(|_| anyhow!("event consumer panicked"))?;
        res
    }

    /// Next event of the consumer queue. Output is flushed whenever no event
    /// is waiting, so that it is written in batches under load and without
    /// delay otherwise, and once its oldest part waited too long.
    fn next_event(cons: &mut EventConsumer, receiver: &Receiver<EbpfEvent>) -> Option<EbpfEvent> {
        cons.sink.flush_overdue_output();
        match receiver.try_recv() {
            Ok(evt) => Some(evt),
            Err(TryRecvError::Empty) => {
                cons.sink.flush_unbuffered_output();
                receiver.recv().ok()
            }
            Err(TryRecvError::Disconnected) => None,
        }
    }

    fn consume(mut cons: EventConsumer, receiver: Receiver<EbpfEvent>) {
        cons.sink.flush_when_idle = true;
        #[cfg(debug_assertions)]
        let mut last_ts = 0;
        #[cfg(debug_assertions)]
        let mut hist = std::collections::VecDeque::with_capacity(ORDER_CHECK_HISTORY);
        #[cfg(debug_assertions)]
        let mut last_batch = 0;

        while let Some(evt) = Self::next_event(&mut cons, &receiver) {
            // this is a debug_assertion testing that events arrive in
            // the order they were generated in eBPF. At this time
            // encoded event's timestamp is the one generated in eBPF
            #[cfg(debug_assertions)]
            {
                let info = evt.info();
                // we skip correlation (passe through events)
                if !matches!(info.etype, Type::CacheHash) {
                    let evt_ts = info.timestamp;
                    let batch = info.batch;
                    debug_assert!(
                        evt_ts >= last_ts,
                        "last={last_ts} (batch={last_batch}) > current={evt_ts} (batch={batch}) \
                         event={}",
                        info.etype.as_str()
                    );
                    // all historical ts must be smaller than current
                    debug_assert!(hist.iter().all(|&ts| ts <= evt_ts));
                    last_ts = evt_ts;
                    last_batch = batch;
                    hist.push_front(evt_ts);
                    hist.truncate(ORDER_CHECK_HISTORY);
                }
            };

            cons.handle_event(evt);
        }
        // the reader has stopped, so whatever is still buffered goes out now
        cons.sink.flush_unbuffered_output();
    }

    /// Runs the event producer until a shutdown signal, reloading it when it
    /// asks for it.
    fn produce(
        conf: &Config,
        current_kernel: KernelVersion,
        vll: VerifierLogLevel,
        sender: &SyncSender<EbpfEvent>,
        mnt_namespaces: &cache::SharedMntNsCache,
    ) -> anyhow::Result<()> {
        loop {
            info!("Starting event producer");
            let kernel_syms = KernelSymbols::from_sys()
                .map_err(|e| anyhow!("failed to build kernel symbols: {e}"))?;
            let mut bpf = kunai::prepare_bpf(current_kernel, &kernel_syms, conf, vll)?;
            let mut prod = EventProducer::with_params(
                &mut bpf,
                conf.clone(),
                sender.clone(),
                Arc::clone(mnt_namespaces),
            )?;

            // we create and pipe a start event
            if let Ok(start) = prod
                .agent_evt_info
                .new_event_with_data(Type::Start, ())
                .inspect_err(|e| error!("failed at generating start event: {e}"))
            {
                prod.pipe_event(EbpfEvent::Start(Box::new(start)));
            }

            // a signal can't stop the reader here: in harden mode, eBPF
            // already blocks signals sent to us, even our own
            let stop = EventFd::new().context("failed to open eventfd")?;
            let reader_stop = stop.try_clone()?;
            // the reader runs while programs get attached, so that their
            // first events don't overflow the buffers
            let reader = thread::Builder::new()
                .name("kunai-reader".into())
                .spawn(move || prod.run(reader_stop))?;

            let attach_result =
                kunai::load_and_attach_bpf(conf, &kernel_syms, current_kernel, &mut bpf);
            // kernel symbols and the BTF parsed during attach are most of our
            // heap and only needed to load programs: don't keep them for the run
            drop(kernel_syms);
            memory::release_free_memory();

            if let Err(e) = attach_result {
                // the reader must end before we return, as the consumer only
                // stops once the reader dropped its sender: panicking beats
                // returning and hanging on the consumer join
                stop.notify().expect("failed to stop the event reader");
                match reader.join() {
                    Ok(Ok(_)) => {}
                    Ok(Err(reader_err)) => error!("event reader failed: {reader_err}"),
                    Err(_) => error!("event reader panicked"),
                }
                return Err(e);
            }

            let exit = reader
                .join()
                .map_err(|_| anyhow!("event reader panicked"))??;
            match exit {
                // programs are detached when bpf is dropped
                ProducerExit::Reload => info!("Reloading event producer"),
                ProducerExit::Shutdown => return Ok(()),
            }
        }
    }

    fn run(opt_ro: Option<RunOpt>, vll: VerifierLogLevel) -> anyhow::Result<()> {
        // checking that we are running as root
        if get_current_uid() != 0 {
            return Err(anyhow::Error::msg(
                "root privileges are required to monitor system events (default behavior). Some \
                 commands do not require root. Use 'kunai help' to see available commands.",
            ));
        }

        let run_dir = PathBuf::from("/run/kunai");
        let pid_file = run_dir.join("kunai.pid");

        // we prevent the service manager to restart kunai when in harden mode
        if !run_dir.exists() {
            let _ = DirBuilder::new()
                .mode(0o700)
                .create(&run_dir)
                .inspect_err(|e| {
                    warn!(
                        "failed to create run dir {}: {e}",
                        run_dir.to_string_lossy()
                    )
                });
        }

        // we read pid from file
        if let Some(pid) = fs::read_to_string(&pid_file)
            .ok()
            .and_then(|s| s.parse::<i32>().ok())
        {
            // the pid still exists
            if kill(pid, 0).is_ok() {
                warn!("An instance of Kunai pid={pid} is already running");
                return Ok(());
            }
        }

        // we write pid to file
        let _ = fs::OpenOptions::new()
            .mode(0o700)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&pid_file)
            .and_then(|mut f| f.write(process::id().to_string().as_bytes()))
            .inspect_err(|e| warn!("failed to write pid file: {e}"));

        let res = Self::inner_run(opt_ro, vll);
        let _ = fs::remove_file(&pid_file).inspect_err(|e| warn!("failed to delete pid file: {e}"));
        res
    }

    fn config(co: ConfigOpt) -> anyhow::Result<()> {
        if co.dump {
            let conf = Config::default();
            // do not use println because to_string already includes a
            // trailing newline. Using print! allow one to easily compute
            // config hash as the one found in start event.
            print!("{}", serde_yaml::to_string(&conf)?);
            return Ok(());
        }

        if co.list_actions {
            for a in Action::variants() {
                let pad = 12usize.saturating_sub(a.as_str().len());
                println!("{a}: {:<pad$}{}", " ", a.description());
            }
            return Ok(());
        }

        if co.list_events {
            for v in bpf_events::Type::variants() {
                if v.is_configurable() {
                    let pad = 25usize.saturating_sub(v.as_str().len());
                    println!("{v}: {:>pad$}", v as u32)
                }
            }
            return Ok(());
        }

        if let Some(p) = co.validate {
            EventConsumer::with_config(
                serde_yaml::from_str(
                    &std::fs::read_to_string(p)
                        .map_err(|e| anyhow!("failed at reading configuration: {e}"))?,
                )
                .map_err(|e| anyhow!("failed at deserializing YAML configuration: {e}"))?,
            )
            .map_err(|e| anyhow!("failed at initializing event consumer: {e}"))?;
        }

        Ok(())
    }

    fn run_command(cmd: &str, args: &[&str]) -> anyhow::Result<()> {
        let output = process::Command::new(cmd).args(args).output()?;

        if !output.status.success() {
            std::io::stdout().write_all(&output.stderr)?;
            std::io::stderr().write_all(&output.stderr)?;
            return Err(anyhow::format_err!(
                "command failed: {cmd} {}",
                args.join(" ")
            ));
        }

        Ok(())
    }

    fn systemd_install(
        o: &InstallOpt,
        install_bin: &Path,
        config_path: &Path,
    ) -> anyhow::Result<()> {
        // we proceed with systemd installation
        let unit_path = &o.unit;
        let unit_name = unit_path
            .file_name()
            .ok_or_else(|| anyhow!("unknown unit name: {}", unit_path.to_string_lossy()))?
            .to_string_lossy();
        let unit = format!(
            r#"[Unit]
Description=Kunai Service

# Documentation
Documentation=https://why.kunai.rocks
Documentation=https://github.com/kunai-project/kunai

# This is needed to start before sysinit.target
DefaultDependencies=no
Before=sysinit.target
After=local-fs.target
After=systemd-journald-audit.socket
# If harden mode is configured, set this to true to
# prevent systemd attempting to stop kunai, which would
# fail.
RefuseManualStop={harden}

[Service]
Type=exec
ExecStart={install_bin} run -c {config_path}
StandardOutput=journal
StandardError=journal

[Install]
Alias=kunai.service
WantedBy=sysinit.target"#,
            harden = o.harden,
            install_bin = install_bin.to_string_lossy(),
            config_path = config_path.to_string_lossy(),
        );

        let mut overwrite_unit = !unit_path.exists();

        if unit_path.exists() && !o.force {
            overwrite_unit = ask_yes_no(
                "Systemd unit file already exists, do you want to overwrite it?",
                false,
            )?;
        }

        if unit_path.exists() {
            println!("Stopping existing kunai service");
            Self::run_command("systemctl", &["stop", &unit_name])?;
        }

        if overwrite_unit || o.force {
            println!(
                "Writing systemd unit file to: {}",
                unit_path.to_string_lossy()
            );
            fs::write(unit_path, unit)?;
        } else {
            return Ok(());
        }

        // we want to enable systemd unit
        if o.enable_unit {
            let unit_name = unit_path
                .file_name()
                .ok_or_else(|| anyhow!("unknown unit name: {}", unit_path.to_string_lossy()))?
                .to_string_lossy();
            println!("Enabling kunai systemd unit");
            // we first need to run daemon-reload because we added a new unit
            Self::run_command("systemctl", &["daemon-reload"])?;
            // then we can enable the unit
            Self::run_command("systemctl", &["enable", &unit_name])?;
        }

        Ok(())
    }

    fn install(o: InstallOpt) -> anyhow::Result<()> {
        let current_kernel = Utsname::kernel_version()
            .map_err(|e| anyhow!("cannot retrieve kernel version: {e}"))?;
        let log_path = &o.log_file;
        let log_dir = log_path.parent().ok_or_else(|| {
            anyhow!(
                "cannot find dirname for log path: {}",
                log_path.to_string_lossy()
            )
        })?;

        // checks on harden mode
        if o.harden {
            if current_kernel < kernel!(5, 7, 0) {
                return Err(anyhow!(
                    "harden mode is not supported for kernels below 5.7.0"
                ));
            }

            if current_kernel >= kernel!(5, 7, 0) && !is_bpf_lsm_enabled()? {
                return Err(anyhow!(
                    "trying to install in harden mode but BPF LSM is not enabled"
                ));
            }
        }

        // we create the directory where to store logs
        println!("Creating log directory: {}", log_dir.to_string_lossy());
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(log_dir)?;

        let config_path = &o.config;
        let config_dir = config_path.parent().ok_or_else(|| {
            anyhow!(
                "cannot find dirname for config path: {}",
                config_path.to_string_lossy()
            )
        })?;
        println!(
            "Creating configuration directory: {}",
            config_dir.to_string_lossy()
        );
        // we create the directory where to store configuration
        fs::create_dir_all(config_dir)?;

        // create configuration for installation
        let conf = Config::default().harden(o.harden).output(config::Output {
            path: log_path.to_string_lossy().to_string(),
            rotate_size: Some(huby::ByteSize::from_mb(10)),
            rotate_interval: Some(Duration::from_mins(15)),
            max_size: Some(huby::ByteSize::from_gb(1)),
            buffered: false,
            max_flush_delay: None,
        });

        let mut overwrite_config = !config_path.exists();
        // we write configuration file
        if config_path.exists() && !o.force {
            overwrite_config = ask_yes_no(
                "Configuration file already exists, do you want to overwrite it?",
                false,
            )?;
        }

        if overwrite_config || o.force {
            println!(
                "Writing configuration file: {}",
                config_path.to_string_lossy()
            );
            fs::write(config_path, serde_yaml::to_string(&conf)?)?;
        }

        // we read our own binary
        let self_bin = fs::read("/proc/self/exe")?;
        let install_bin = PathBuf::from(&o.install_dir).join(DEFAULT_FILENAME);
        println!("Writing kunai binary to: {}", install_bin.to_string_lossy());
        // we write kunai bin
        fs::write(&install_bin, self_bin)?;

        // setting file permission
        let mode = fs::metadata(&install_bin)?.permissions().mode() & 0o000777;

        println!(
            "Setting file permission: chmod +x {}",
            install_bin.to_string_lossy()
        );
        // make the binary executable
        fs::set_permissions(&install_bin, PermissionsExt::from_mode(mode | 0o111))?;

        if !o.systemd {
            return Ok(());
        }

        Self::systemd_install(&o, &install_bin, config_path)
    }

    fn uninstall(o: UninstallOpt) -> anyhow::Result<()> {
        let mut to_rm = vec![&o.bin];
        let unit_name = o
            .unit
            .file_name()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();

        if o.all {
            to_rm.push(&o.config_dir);
            to_rm.push(&o.log_dir);
        }

        to_rm.push(&o.unit);

        println!("Following files and directory will be deleted: ");
        for p in to_rm.iter() {
            if p.exists() {
                println!("\t{}", p.to_string_lossy())
            }
        }

        if o.unit.exists() {
            println!(
                "Following service will be stopped and uninstalled: {} -> {}",
                unit_name,
                o.unit.to_string_lossy()
            );
        }

        if !o.force {
            println!("\nThis action cannot be undone.");
            print!("Do you want to continue? [y/N] ");
            std::io::stdout().flush()?;

            let mut input = String::new();
            std::io::stdin().read_line(&mut input)?;

            if !input.trim().eq_ignore_ascii_case("y") {
                println!("Uninstall cancelled.");
                return Ok(());
            }
        }

        // if any we must stop service first
        if o.unit.exists() {
            println!("Uninstall systemd service: {}", unit_name);

            // stop and disable unit
            Self::run_command("systemctl", &["stop", &unit_name])?;
            Self::run_command("systemctl", &["disable", &unit_name])?;

            // delete unit file
            let _ =
                fs::remove_file(&o.unit).inspect_err(|e| error!("failed to remove unit file: {e}"));

            // leave systemd in a consistent state
            // Note: error does not abort uninstall process
            let _ =
                Self::run_command("systemctl", &["daemon-reload"]).inspect_err(|e| error!("{e}"));
        }

        // we finally delete files / directories
        for p in to_rm.iter() {
            println!("removing: {}", p.to_string_lossy());
            if p.is_dir() {
                fs::remove_dir_all(p).map_err(|e| {
                    anyhow!("failed to delete directory {}: {e}", p.to_string_lossy())
                })?;
            } else if p.is_file() {
                fs::remove_file(p)
                    .map_err(|e| anyhow!("failed to delete file {}: {e}", p.to_string_lossy()))?;
            }
        }

        Ok(())
    }

    fn logs(o: LogsOpt) -> anyhow::Result<()> {
        let output = o.log_file.unwrap_or({
            let config: Config = serde_yaml::from_reader(
                File::open(o.config).map_err(|e| anyhow!("failed to read config file: {e}"))?,
            )
            .map_err(|e| anyhow!("failed to parse config file: {e}"))?;

            PathBuf::from(config.output.path)
        });

        if !output.is_file() {
            return Err(anyhow!(
                "kunai output={} is not a regular file",
                output.to_string_lossy()
            ));
        }

        // for the time being kunai does not allow specifying custom
        // log storage options so we can fix them
        let fd = firo::OpenOptions::new()
            .compression(firo::Compression::Gzip)
            .open(&output)?;

        let reader = BufReader::new(fd);

        for line in reader.lines() {
            let line = line.map_err(|e| anyhow!("failed to read log file:{e}"))?;

            // depending how the service got stopped some null
            // bytes may appear in stop / start transition
            let line = line.trim_matches('\0');

            println!("{line}",);
        }

        Ok(())
    }
}

fn main() -> Result<(), anyhow::Error> {
    let c = {
        let c: clap::Command = Cli::command();
        let styles = styling::Styles::styled()
            .header(styling::AnsiColor::Green.on_default() | styling::Effects::BOLD)
            .usage(styling::AnsiColor::Green.on_default() | styling::Effects::BOLD)
            .literal(styling::AnsiColor::Blue.on_default() | styling::Effects::BOLD)
            .placeholder(styling::AnsiColor::Cyan.on_default());

        c.styles(styles).help_template(
            r#"{about-with-newline}
{author-with-newline}
{usage-heading} {usage}

{all-args}"#,
        )
    };

    let cli: Cli = Cli::from_arg_matches(&c.get_matches())?;

    // Handling any CLI argument not needing to run eBPF
    // setting log level according to the verbosity level
    let mut log_level = LevelFilter::Warn;
    match cli.verbose {
        1 => log_level = LevelFilter::Info,
        2 => log_level = LevelFilter::Debug,
        3..=u8::MAX => log_level = LevelFilter::Trace,
        _ => {}
    }

    // silent out logging if specified in CLI
    if cli.silent {
        log_level = LevelFilter::Off;
    }

    let mut verifier_level = match std::env::var("VERIFIER_LOG_LEVEL") {
        Ok(s) => match s.as_str() {
            "debug" => VerifierLogLevel::DEBUG,
            "verbose" => VerifierLogLevel::VERBOSE,
            "disable" => VerifierLogLevel::DISABLE,
            _ => VerifierLogLevel::STATS,
        },
        _ => VerifierLogLevel::STATS,
    };

    // handling debugging flag
    if cli.debug {
        log_level = LevelFilter::Debug;
        verifier_level = VerifierLogLevel::DEBUG;
    }

    // building the logger
    Builder::new().filter_level(log_level).init();

    match cli.command {
        Some(Command::Install(o)) => Command::install(o),
        Some(Command::Uninstall(o)) => Command::uninstall(o),
        Some(Command::Config(o)) => Command::config(o),
        Some(Command::Replay(o)) => Command::replay(o),
        Some(Command::Test(o)) => Command::test(o),
        Some(Command::Logs(o)) => Command::logs(o),
        Some(Command::Run(o)) => Command::run(Some(o), verifier_level),
        None => Command::run(None, verifier_level),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kunai::util::NS_PER_SEC;

    fn creds(uid: u32) -> creds::Creds {
        creds::Creds {
            uid,
            ..Default::default()
        }
    }

    fn event_consumer() -> EventConsumer<'static> {
        EventConsumer {
            system_info: SystemInfo {
                host_uuid: uuid::Uuid::nil(),
                hostname: "test".into(),
                mount_ns: Mnt::from_inum(0),
            },
            filter: Filter::all_enabled(),
            random: 0,
            table: ProcessTable::default(),
            exited_tasks: 0,
            tcp_dns_streams: TcpDnsStreams::default(),
            sink: EventSink {
                config: Config::default(),
                json_buf: Vec::new(),
                engine: Engine::new(),
                iocs: HashMap::new(),
                caches: Caches::with_max_entries(16),
                killed_tasks: LruHashSet::with_max_entries(16),
                output: Output::Memory(Vec::new()),
                file_scanner: None,
                magic_db: magic_db::load().unwrap(),
                scan_events_enabled: false,
                actions_enabled: true,
                flush_when_idle: false,
                pending_since: None,
            },
        }
    }

    #[test]
    fn output_flushed_when_queue_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.json");
        let mut config = Config::default();
        config.output.path = path.to_string_lossy().into();

        let mut c = event_consumer();
        c.sink.output = EventConsumer::prepare_output(&config).unwrap();
        c.sink.config = config;
        c.sink.flush_when_idle = true;

        let (sender, receiver) = mpsc::sync_channel(4);
        sender.send(prctl_event(task_info(100, creds(0)))).unwrap();

        // while events are waiting, serialized events stay buffered
        assert!(Command::next_event(&mut c, &receiver).is_some());
        c.sink.serialize_print(&serde_json::json!({"n": 1}));
        assert_eq!(fs::read_to_string(&path).unwrap(), "");

        // once the queue is empty, they are written before waiting
        let late = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            sender.send(prctl_event(task_info(100, creds(0)))).unwrap();
        });
        assert!(Command::next_event(&mut c, &receiver).is_some());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"n\":1}\n");
        late.join().unwrap();
    }

    // consumer writing to an events file of `dir`, as the live consumer does
    fn file_output_consumer(
        dir: &std::path::Path,
        max_flush_delay: Option<Duration>,
    ) -> (EventConsumer<'static>, PathBuf) {
        let path = dir.join("events.json");
        let mut config = Config::default();
        config.output.path = path.to_string_lossy().into();
        config.output.max_flush_delay = max_flush_delay;
        let mut c = event_consumer();
        c.sink.output = EventConsumer::prepare_output(&config).unwrap();
        c.sink.config = config;
        c.sink.flush_when_idle = true;
        (c, path)
    }

    #[test]
    fn output_flushed_once_overdue_while_events_wait() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = file_output_consumer(dir.path(), Some(Duration::from_millis(20)));
        let (sender, receiver) = mpsc::sync_channel(4);
        for _ in 0..3 {
            sender.send(prctl_event(task_info(100, creds(0)))).unwrap();
        }

        // the queue never empties, yet output waits no longer than allowed
        assert!(Command::next_event(&mut c, &receiver).is_some());
        c.sink.serialize_print(&serde_json::json!({"n": 1}));
        assert!(Command::next_event(&mut c, &receiver).is_some());
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        thread::sleep(Duration::from_millis(25));
        assert!(Command::next_event(&mut c, &receiver).is_some());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"n\":1}\n");
    }

    #[test]
    fn output_flushed_before_reading_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = file_output_consumer(dir.path(), None);
        let ns: Mnt = Mnt::from_pid(process::id()).expect("own mount namespace");
        c.sink
            .caches
            .cache_mnt_ns(process::id() as i32, ns, None)
            .expect("own namespace opens");
        let hashed = dir.path().join("hashed");
        fs::write(&hashed, "content").unwrap();

        c.sink.serialize_print(&serde_json::json!({"n": 1}));
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        // hashing reads the file, which may block for long
        c.sink
            .get_hashes_in_ns(Some(ns), &cache::Path::from(hashed));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"n\":1}\n");
    }

    #[test]
    fn output_flushed_at_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = file_output_consumer(dir.path(), None);
        c.sink.serialize_print(&serde_json::json!({"n": 1}));
        let (sender, receiver) = mpsc::sync_channel::<EbpfEvent>(1);
        drop(sender);

        Command::consume(c, receiver);
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"n\":1}\n");
    }

    #[test]
    fn buffered_stdout_and_stderr_keep_their_own_buffering() {
        // stdout then writes every line through, stderr writes everything
        let Output::Stdout(o) = Output::stdout(true) else {
            panic!("stdout output")
        };
        assert_eq!(o.capacity(), 0);
        let Output::Stderr(o) = Output::stderr(true) else {
            panic!("stderr output")
        };
        assert_eq!(o.capacity(), 0);
        let Output::Stdout(o) = Output::stdout(false) else {
            panic!("stdout output")
        };
        assert_eq!(o.capacity(), OUTPUT_BUF_CAP);
    }

    fn task_info(pid: i32, creds: creds::Creds) -> TaskInfo {
        TaskInfo {
            pid,
            tgid: 100,
            tg_uuid: kunai_common::uuid::ProcUuid {
                leader_start_time_ns: 0,
                random: 0,
                tgid: 100,
            },
            creds,
            ..Default::default()
        }
    }

    fn clone_event(task: TaskInfo, parent: TaskInfo) -> EbpfEvent {
        EbpfEvent::Clone(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype: Type::Clone,
                process: task,
                parent,
                ..Default::default()
            },
            data: bpf_events::CloneData {
                flags: 0,
                executable: Default::default(),
                argv: Default::default(),
                cgroup: Default::default(),
                nodename: Default::default(),
            },
        }))
    }

    fn execve_event(task: TaskInfo, exe: &[u8]) -> EbpfEvent {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let exe =
            kunai_common::path::Path::try_from(PathBuf::from(OsStr::from_bytes(exe))).unwrap();

        EbpfEvent::Execve(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype: Type::Execve,
                process: task,
                ..Default::default()
            },
            data: bpf_events::ExecveData {
                executable: exe,
                interpreter: exe,
                argv: Default::default(),
                cgroup: Default::default(),
                nodename: Default::default(),
                user_ns: Default::default(),
                rc: 0,
            },
        }))
    }

    fn commit_creds_event(task: TaskInfo, new: creds::Creds) -> EbpfEvent {
        EbpfEvent::CommitCreds(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype: Type::CommitCreds,
                process: task,
                ..Default::default()
            },
            data: bpf_events::CommitCredsData {
                old: task.creds,
                new,
            },
        }))
    }

    fn prctl_event(task: TaskInfo) -> EbpfEvent {
        EbpfEvent::Prctl(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype: Type::Prctl,
                process: task,
                ..Default::default()
            },
            data: Default::default(),
        }))
    }

    fn event_at(timestamp: u64) -> EbpfEvent {
        let mut event = prctl_event(TaskInfo::default());
        event.info_mut().timestamp = timestamp;
        event
    }

    fn pop_timestamps(pipe: &mut EventPipe, watermark: u64) -> Vec<u64> {
        let mut timestamps = vec![];
        while let Some(event) = pipe.pop_older_than(watermark) {
            timestamps.push(event.info().timestamp);
        }
        timestamps
    }

    #[test]
    fn pipe_releases_only_events_older_than_watermark_in_order() {
        let mut pipe = EventPipe::default();
        for ts in [30, 10, 20, 40] {
            pipe.push(event_at(ts));
        }

        assert_eq!(pop_timestamps(&mut pipe, 30), vec![10, 20]);
        assert_eq!(pop_timestamps(&mut pipe, 30), Vec::<u64>::new());

        // an event read later but older than what is left goes first
        pipe.push(event_at(25));
        assert_eq!(pop_timestamps(&mut pipe, u64::MAX), vec![25, 30, 40]);
        assert!(pipe.is_empty());
    }

    #[test]
    fn pipe_keeps_events_with_equal_timestamps() {
        let mut pipe = EventPipe::default();
        pipe.push(event_at(10));
        pipe.push(event_at(10));

        assert_eq!(pop_timestamps(&mut pipe, u64::MAX), vec![10, 10]);
    }

    // the only possible kill victim is a child owned by the test
    fn spawn_victim() -> (std::process::Child, TaskInfo) {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let start_ticks = procfs::process::Process::new(pid)
            .unwrap()
            .stat()
            .unwrap()
            .starttime;
        let ns_per_tick = NS_PER_SEC / kunai::util::get_clk_tck().unwrap();

        let mut task = task_info(pid, creds(0));
        task.tgid = pid;
        task.tg_uuid = kunai_common::uuid::ProcUuid::new(start_ticks * ns_per_tick, 0, pid);
        (child, task)
    }

    fn consumer_killing(tgid: i32) -> EventConsumer<'static> {
        let mut compiler = Compiler::new();
        compiler
            .load_rules_from_str(format!(
                "name: test.kill\nactions: [kill]\nmatches:\n  $task: .info.task.tgid == \
                 '{tgid}'\ncondition: $task\n"
            ))
            .unwrap();

        let mut consumer = event_consumer();
        consumer.sink.engine = Engine::try_from(compiler).unwrap();
        consumer
    }

    // a SIGKILL sent earlier is queued before this SIGTERM, so it wins
    fn terminate(mut child: std::process::Child) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;

        kill(child.id() as i32, libc::SIGTERM).unwrap();
        child.wait().unwrap().signal()
    }

    #[test]
    fn execve_with_hostile_exe_and_comm_is_printed() {
        let mut consumer = event_consumer();
        let mut task = task_info(100, creds(1000));
        task.comm[..11].copy_from_slice(b"kunai_bad_\xff");

        consumer.handle_event(execve_event(task, b"/tmp/kunai_bad_\xff"));

        let json: serde_json::Value = serde_json::from_slice(&consumer.sink.json_buf).unwrap();
        assert_eq!(json["info"]["task"]["name"], "kunai_bad_\\xff");
        assert_eq!(json["data"]["exe"]["path"], "/tmp/kunai_bad_\\xff");
    }

    #[test]
    fn clone_seeds_each_tasks_own_creds() {
        let mut consumer = event_consumer();
        let leader = task_info(100, creds(1000));
        let child = task_info(101, creds(1001));

        for (task, parent) in [(leader, TaskInfo::default()), (child, leader)] {
            consumer.handle_event(clone_event(task, parent));
        }

        let leader_task = &consumer.table.tasks[&TaskKey::from(&leader)];
        let child_task = &consumer.table.tasks[&TaskKey::from(&child)];
        assert_eq!(leader_task.expected_creds, leader.creds);
        assert_eq!(leader_task.reported_creds, None);
        assert_eq!(child_task.expected_creds, child.creds);
        assert_eq!(child_task.reported_creds, None);
    }

    #[test]
    fn commit_creds_seeds_first_seen_task_with_new_creds() {
        let mut consumer = event_consumer();
        let ti = task_info(100, creds(1000));
        let new = creds::Creds {
            uid: 1001,
            gid: 1002,
            euid: 1003,
            egid: 1004,
            suid: 1005,
            sgid: 1006,
            fsuid: 1007,
            fsgid: 1008,
            cap_effective: 1 << 12,
            cap_permitted: 1 << 13,
            cap_inheritable: 1 << 14,
        };

        consumer.handle_event(commit_creds_event(ti, new));

        let task = &consumer.table.tasks[&TaskKey::from(&ti)];
        assert_eq!(task.expected_creds, new);
        assert_eq!(task.reported_creds, None);
    }

    #[test]
    fn commit_creds_refreshes_only_committing_task_and_rearms_reporting() {
        let mut consumer = event_consumer();
        let mut ti = task_info(101, creds(1000));
        let key = TaskKey::from(&ti);
        let sibling = task_info(100, creds(2000));
        let sibling_key = TaskKey::from(&sibling);
        consumer.table.track_task(&ti, 0);
        consumer.table.track_task(&sibling, 0);
        consumer
            .table
            .tasks
            .get_mut(&sibling_key)
            .unwrap()
            .reported_creds = Some(creds(2001));

        ti.creds = creds(1001);
        consumer.handle_event(prctl_event(ti));
        assert_eq!(consumer.table.tasks[&key].expected_creds, creds(1000));
        assert_eq!(consumer.table.tasks[&key].reported_creds, Some(ti.creds));

        let new = creds(1002);
        consumer.handle_event(commit_creds_event(ti, new));
        assert_eq!(consumer.table.tasks[&key].expected_creds, new);
        assert_eq!(consumer.table.tasks[&key].reported_creds, None);
        assert_eq!(
            consumer.table.tasks[&sibling_key].expected_creds,
            sibling.creds
        );
        assert_eq!(
            consumer.table.tasks[&sibling_key].reported_creds,
            Some(creds(2001))
        );

        ti.creds = new;
        consumer.handle_event(prctl_event(ti));
        assert_eq!(consumer.table.tasks[&key].reported_creds, None);

        ti.creds = creds(1001);
        consumer.handle_event(prctl_event(ti));
        assert_eq!(consumer.table.tasks[&key].expected_creds, new);
        assert_eq!(consumer.table.tasks[&key].reported_creds, Some(ti.creds));
    }

    #[test]
    fn replay_does_not_run_actions() {
        // the event identifies the child, so a kill run by replay would reach it
        let (child, task) = spawn_victim();
        let pid = task.pid;

        let mut consumer = event_consumer();
        consumer.handle_event(prctl_event(task));

        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("events.json");
        let rule = dir.path().join("kill.gen");
        fs::write(&log, &consumer.sink.json_buf).unwrap();
        fs::write(
            &rule,
            format!(
                "name: test.replay.kill\nactions: [kill]\nmatches:\n  $task: .info.task.pid == \
                 '{pid}'\ncondition: $task\n"
            ),
        )
        .unwrap();

        let replayed = Command::replay(ReplayOpt {
            config: None,
            all: false,
            bench: false,
            rules: Some(vec![rule]),
            iocs: None,
            min_severity: None,
            log_files: vec![log.to_string_lossy().into_owned()],
        });

        let signal = terminate(child);
        replayed.unwrap();
        assert_eq!(signal, Some(libc::SIGTERM));
    }

    #[test]
    fn kill_signals_matching_process() {
        let (child, task) = spawn_victim();
        let mut consumer = consumer_killing(task.tgid);

        consumer.handle_event(prctl_event(task));

        assert_eq!(terminate(child), Some(libc::SIGKILL));
    }

    #[test]
    fn kill_spares_process_reusing_pid() {
        let (child, mut task) = spawn_victim();
        // the event comes from an older process which held the same PID
        task.tg_uuid.leader_start_time_ns -= NS_PER_SEC;
        let mut consumer = consumer_killing(task.tgid);

        consumer.handle_event(prctl_event(task));

        assert_eq!(terminate(child), Some(libc::SIGTERM));
        // a mismatch is final, so later detections must not retry it
        assert!(
            consumer
                .sink
                .killed_tasks
                .contains(&task.tg_uuid.into_uuid())
        );
    }

    #[test]
    fn kill_targets_thread_group_of_event_thread() {
        let (child, mut task) = spawn_victim();
        // above the kernel's PID_MAX_LIMIT, so this TID can never be signalled
        task.pid = i32::MAX;
        let mut consumer = consumer_killing(task.tgid);

        consumer.handle_event(prctl_event(task));

        assert_eq!(terminate(child), Some(libc::SIGKILL));
    }

    #[test]
    fn no_divergence_never_fires() {
        assert!(!creds_diverged(creds(0), creds(0), None));
        assert!(!creds_diverged(creds(0), creds(0), Some(creds(1000))));
    }

    #[test]
    fn new_divergence_fires_when_nothing_reported_yet() {
        assert!(creds_diverged(creds(0), creds(1000), None));
    }

    #[test]
    fn same_divergence_does_not_refire() {
        assert!(!creds_diverged(creds(0), creds(1000), Some(creds(1000))));
    }

    #[test]
    fn different_divergence_fires_again() {
        // previously reported uid=1000, task has since drifted to uid=1001:
        // a new divergence, must fire even though one was already reported
        assert!(creds_diverged(creds(0), creds(1001), Some(creds(1000))));
    }

    #[test]
    fn reported_value_equal_to_baseline_still_fires() {
        // last_reported happens to equal the baseline itself (not current):
        // still a live divergence, must fire
        assert!(creds_diverged(creds(0), creds(1000), Some(creds(0))));
    }

    const RESOLVED_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 7);

    fn tracked_process(consumer: &mut EventConsumer, tgid: i32, parent: TaskInfo) -> TaskInfo {
        let mut task = task_info(tgid, creds(1000));
        task.tgid = tgid;
        task.tg_uuid.tgid = tgid;
        consumer.table.insert_process(
            &task,
            PathBuf::from("/usr/bin/app"),
            None,
            String::new(),
            &[],
            ProcKey::from(&parent),
            parent,
        );
        task
    }

    fn resolve(consumer: &mut EventConsumer, task: TaskInfo, name: &str) {
        let info = consumer.build_std_event_info(bpf_events::EventInfo {
            process: task,
            ..Default::default()
        });
        consumer.update_resolved(IpAddr::V4(RESOLVED_IP), name, &info);
    }

    fn connect_event(task: TaskInfo) -> EbpfEvent {
        EbpfEvent::Connect(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype: Type::Connect,
                process: task,
                ..Default::default()
            },
            data: bpf_events::ConnectData {
                socket: Default::default(),
                src: Default::default(),
                dst: kunai_common::net::SockAddr::new_v4_from_be(u32::from(RESOLVED_IP), 443),
            },
        }))
    }

    fn send_data_event(task: TaskInfo) -> EbpfEvent {
        EbpfEvent::SendEntropy(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype: Type::SendData,
                process: task,
                ..Default::default()
            },
            data: bpf_events::SendEntropyData {
                socket: Default::default(),
                src: Default::default(),
                dst: kunai_common::net::SockAddr::new_v4_from_be(u32::from(RESOLVED_IP), 443),
                freq: [0; 256],
                freq_sum: 0,
                real_data_size: 0,
            },
        }))
    }

    fn printed_json(consumer: &mut EventConsumer, event: EbpfEvent) -> serde_json::Value {
        consumer.handle_event(event);
        serde_json::from_slice(&consumer.sink.json_buf).unwrap()
    }

    #[test]
    fn own_dns_answer_labels_own_connection() {
        let mut consumer = event_consumer();
        let app = tracked_process(&mut consumer, 200, TaskInfo::default());
        let other = tracked_process(&mut consumer, 300, TaskInfo::default());
        resolve(&mut consumer, app, "good.example");
        resolve(&mut consumer, other, "evil.example");

        let json = printed_json(&mut consumer, connect_event(app));

        assert_eq!(json["data"]["dst"]["hostname"], "good.example");
    }

    #[test]
    fn other_process_dns_answer_does_not_label_connection() {
        let mut consumer = event_consumer();
        let app = tracked_process(&mut consumer, 200, TaskInfo::default());
        let other = tracked_process(&mut consumer, 300, TaskInfo::default());
        resolve(&mut consumer, other, "evil.example");

        let json = printed_json(&mut consumer, connect_event(app));

        assert_eq!(json["data"]["dst"]["hostname"], "?");
    }

    #[test]
    fn other_process_dns_answer_does_not_label_sent_data() {
        let mut consumer = event_consumer();
        let app = tracked_process(&mut consumer, 200, TaskInfo::default());
        let other = tracked_process(&mut consumer, 300, TaskInfo::default());
        resolve(&mut consumer, other, "evil.example");

        let json = printed_json(&mut consumer, send_data_event(app));

        assert_eq!(json["data"]["dst"]["hostname"], "?");
    }

    // a parent could otherwise make a legitimate child carry its forged label
    #[test]
    fn parent_dns_answer_does_not_label_child_connection() {
        let mut consumer = event_consumer();
        let parent = tracked_process(&mut consumer, 200, TaskInfo::default());
        let child = tracked_process(&mut consumer, 201, parent);
        resolve(&mut consumer, parent, "update.example");

        let json = printed_json(&mut consumer, connect_event(child));

        assert_eq!(json["data"]["dst"]["hostname"], "?");
    }

    #[test]
    fn exec_drops_dns_answers_of_previous_image() {
        let mut consumer = event_consumer();
        let app = tracked_process(&mut consumer, 200, TaskInfo::default());
        resolve(&mut consumer, app, "update.example");

        consumer.handle_event(execve_event(app, b"/usr/bin/curl"));
        let json = printed_json(&mut consumer, connect_event(app));

        assert_eq!(json["data"]["dst"]["hostname"], "?");
    }

    /// DNS answer with one A record for `name`.
    fn dns_answer(name: &str, ip: std::net::Ipv4Addr) -> Vec<u8> {
        // id, flags (standard response), 1 question, 1 answer
        let mut message = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        // end of name, type A, class IN
        message.extend_from_slice(&[0, 0, 1, 0, 1]);
        // pointer to the question name, type A, class IN, ttl 60, 4 bytes
        message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        message.extend_from_slice(&ip.octets());
        message
    }

    fn tcp_chunk_event(task: TaskInfo, stream_offset: u64, data: &[u8]) -> EbpfEvent {
        let resolver = std::net::Ipv4Addr::new(192, 0, 2, 53);
        EbpfEvent::TcpChunk(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype: Type::TcpChunk,
                process: task,
                ..Default::default()
            },
            data: bpf_events::TcpChunk {
                dst: kunai_common::net::SockAddr::new_v4_from_be(u32::from(resolver), 53),
                stream_offset,
                copied_len: data.len() as u32,
                data: kunai_common::buffer::Buffer::from_bytes(data),
                ..Default::default()
            },
        }))
    }

    #[test]
    fn dns_answer_over_tcp_is_printed_as_dns_query() {
        let mut consumer = event_consumer();
        let app = tracked_process(&mut consumer, 200, TaskInfo::default());
        let answer = dns_answer("tcp.example", RESOLVED_IP);
        let length_prefix = (answer.len() as u16).to_be_bytes();

        consumer.handle_event(tcp_chunk_event(app, 0, &length_prefix));
        let json = printed_json(&mut consumer, tcp_chunk_event(app, 2, &answer));

        assert_eq!(json["info"]["event"]["name"], "dns_query");
        assert_eq!(json["data"]["query"], "tcp.example");
        assert_eq!(
            json["data"]["response"],
            serde_json::json!([RESOLVED_IP.to_string()])
        );
    }

    #[test]
    fn ip_ioc_matches_connection_to_ip_resolved_elsewhere() {
        let mut consumer = event_consumer();
        consumer.sink.iocs.insert(RESOLVED_IP.to_string(), 5);
        let attacker = tracked_process(&mut consumer, 300, TaskInfo::default());
        let victim = tracked_process(&mut consumer, 400, TaskInfo::default());
        resolve(&mut consumer, attacker, "update.example");

        let json = printed_json(&mut consumer, connect_event(victim));

        assert_eq!(
            json["detection"]["iocs"],
            serde_json::json!([RESOLVED_IP.to_string()])
        );
    }

    fn output_lines(consumer: &EventConsumer) -> Vec<serde_json::Value> {
        let Output::Memory(output) = &consumer.sink.output else {
            panic!("tests must write to memory");
        };
        serde_json::Deserializer::from_slice(output)
            .into_iter()
            .map(Result::unwrap)
            .collect()
    }

    fn consumer_with_rules(rules: &[String]) -> EventConsumer<'static> {
        let mut compiler = Compiler::new();
        for rule in rules {
            compiler.load_rules_from_str(rule).unwrap();
        }
        let mut consumer = event_consumer();
        consumer.sink.engine = Engine::try_from(compiler).unwrap();
        consumer
    }

    // header holds the rule's name, and optionally its type and actions
    fn task_rule(header: &str, tgid: i32) -> String {
        format!("{header}\nmatches:\n  $task: .info.task.tgid == '{tgid}'\ncondition: $task\n")
    }

    #[test]
    fn event_matching_detection_and_filter_is_printed_once_with_both() {
        let mut consumer = consumer_with_rules(&[
            task_rule("name: test.detection", 100),
            task_rule("name: test.filter\ntype: filter", 100),
        ]);

        consumer.handle_event(prctl_event(task_info(100, creds(1000))));

        let lines = output_lines(&consumer);
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0]["detection"]["rules"],
            serde_json::json!(["test.detection"])
        );
        assert_eq!(
            lines[0]["filter"]["rules"],
            serde_json::json!(["test.filter"])
        );
    }

    #[test]
    fn filter_rule_cannot_kill() {
        let (child, task) = spawn_victim();
        let mut consumer = consumer_with_rules(&[
            task_rule("name: test.detection", task.tgid),
            task_rule(
                "name: test.filter\ntype: filter\nactions: [kill]",
                task.tgid,
            ),
        ]);

        consumer.handle_event(prctl_event(task));

        assert_eq!(terminate(child), Some(libc::SIGTERM));
    }

    #[test]
    fn scan_files_asked_by_detection_and_filter_runs_once() {
        let mut consumer = consumer_with_rules(&[
            task_rule("name: test.detection\nactions: [scan-files]", 100),
            task_rule(
                "name: test.filter\ntype: filter\nactions: [scan-files]",
                100,
            ),
        ]);
        consumer.sink.scan_events_enabled = true;
        let mut task = tracked_process(&mut consumer, 100, TaskInfo::default());
        // the scan fails in this unknown namespace but still reports a file_scan event
        task.namespaces.mnt = BpfOption::Some(1);

        consumer.handle_event(prctl_event(task));

        let scans = output_lines(&consumer)
            .into_iter()
            .filter(|line| line["info"]["event"]["name"] == "file_scan")
            .count();
        assert_eq!(scans, 1);
    }

    // scans files of events whose `field` is `path`, and prints every file_scan event
    fn consumer_scanning(field: &str, path: &Path) -> (EventConsumer<'static>, TaskInfo) {
        let scan_rule = format!(
            "name: test.scan\nactions: [scan-files]\nmatches:\n  $file: {field} == \
             '{}'\ncondition: $file\n",
            path.display()
        );
        let filter_rule = "name: test.filter\ntype: filter\nmatches:\n  $scan: .info.event.name \
                           == 'file_scan'\ncondition: $scan\n";
        let mut consumer = consumer_with_rules(&[scan_rule, filter_rule.into()]);
        consumer.sink.config.scanner.show_positive_file_scan = false;
        consumer.sink.scan_events_enabled = true;
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source("rule evil { strings: $s = \"evil\" condition: $s }")
            .unwrap();
        consumer.sink.file_scanner = Some(Scanner::with_rules(compiler.build()));

        let ns = Mnt::from_pid::<Mnt>(process::id()).unwrap();
        consumer
            .sink
            .caches
            .cache_mnt_ns(process::id() as i32, ns, None)
            .unwrap();
        let mut task = task_info(100, creds(1000));
        task.namespaces.mnt = BpfOption::Some(ns.inum);
        (consumer, task)
    }

    // `path` with its current metadata, as eBPF reports it
    fn kernel_path(path: &Path) -> kunai_common::path::Path {
        use kunai_common::time::Time;
        use std::os::unix::fs::MetadataExt;

        let meta = fs::metadata(path).unwrap();
        let mut p = kunai_common::path::Path::try_from(path.to_path_buf()).unwrap();
        p.metadata = BpfOption::Some(kunai_common::path::Metadata {
            ino: meta.ino(),
            size: meta.size() as i64,
            atime: Time::new(meta.atime(), meta.atime_nsec()),
            mtime: Time::new(meta.mtime(), meta.mtime_nsec()),
            ctime: Time::new(meta.ctime(), meta.ctime_nsec()),
            ..Default::default()
        });
        p
    }

    fn execve_event_of_file(task: TaskInfo, exe: &Path) -> EbpfEvent {
        let mut event = execve_event(task, b"");
        let EbpfEvent::Execve(e) = &mut event else {
            unreachable!("execve_event builds an execve");
        };
        e.data.executable = kernel_path(exe);
        e.data.interpreter = e.data.executable;
        event
    }

    fn file_event_of_file(etype: Type, task: TaskInfo, path: &Path) -> EbpfEvent {
        EbpfEvent::File(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype,
                process: task,
                ..Default::default()
            },
            data: bpf_events::FileData {
                path: kernel_path(path),
            },
        }))
    }

    fn mmap_exec_event_of_file(task: TaskInfo, path: &Path) -> EbpfEvent {
        EbpfEvent::MmapExec(Box::new(bpf_events::Event {
            info: bpf_events::EventInfo {
                etype: Type::MmapExec,
                process: task,
                ..Default::default()
            },
            data: bpf_events::MmapExecData {
                filename: kernel_path(path),
            },
        }))
    }

    // what an attacker does between the kernel event and the scan
    fn swap_for_benign(path: &Path) {
        let benign = path.with_extension("benign");
        fs::write(&benign, b"benign").unwrap();
        fs::rename(&benign, path).unwrap();
    }

    fn file_scans(consumer: &EventConsumer) -> Vec<serde_json::Value> {
        output_lines(consumer)
            .into_iter()
            .filter(|line| line["info"]["event"]["name"] == "file_scan")
            .collect()
    }

    fn assert_scanned_evil(scan: &serde_json::Value) {
        assert_eq!(scan["data"]["positives"], 1);
        assert_eq!(scan["data"]["scan_error"], serde_json::Value::Null);
    }

    fn assert_swap_detected(scan: &serde_json::Value) {
        assert_eq!(scan["data"]["positives"], 0);
        let error = scan["data"]["scan_error"].as_str().unwrap();
        assert!(error.contains("changed since kernel event"), "{error}");
    }

    #[test]
    fn execve_scan_files_scans_the_executed_file() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("exe");
        fs::write(&exe, b"evil").unwrap();
        let (mut consumer, task) = consumer_scanning(".data.exe.path", &exe);

        consumer.handle_event(execve_event_of_file(task, &exe));

        let scans = file_scans(&consumer);
        assert_eq!(scans.len(), 1);
        assert_scanned_evil(&scans[0]);
    }

    #[test]
    fn execve_scan_files_detects_a_swapped_file() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("exe");
        fs::write(&exe, b"evil").unwrap();
        let (mut consumer, task) = consumer_scanning(".data.exe.path", &exe);
        let event = execve_event_of_file(task, &exe);

        swap_for_benign(&exe);
        consumer.handle_event(event);

        let scans = file_scans(&consumer);
        assert_eq!(scans.len(), 1);
        assert_swap_detected(&scans[0]);
    }

    #[test]
    fn tracked_exe_scan_files_detects_a_swapped_file() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("exe");
        fs::write(&exe, b"evil").unwrap();
        let (mut consumer, task) = consumer_scanning(".data.exe.path", &exe);
        consumer.handle_event(execve_event_of_file(task, &exe));

        // the exe of a later event comes from the process table
        swap_for_benign(&exe);
        consumer.handle_event(prctl_event(task));

        let scans = file_scans(&consumer);
        assert_eq!(scans.len(), 2);
        assert_scanned_evil(&scans[0]);
        assert_swap_detected(&scans[1]);
    }

    #[test]
    fn mmap_exec_scan_files_detects_a_swapped_file() {
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("lib.so");
        fs::write(&lib, b"evil").unwrap();
        let (mut consumer, task) = consumer_scanning(".data.mapped.path", &lib);
        let event = mmap_exec_event_of_file(task, &lib);

        swap_for_benign(&lib);
        consumer.handle_event(event);

        let scans = file_scans(&consumer);
        assert_eq!(scans.len(), 1);
        assert_swap_detected(&scans[0]);
    }

    #[test]
    fn file_event_scan_files_detects_a_swapped_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, b"evil").unwrap();
        let (mut consumer, task) = consumer_scanning(".data.path", &path);
        let event = file_event_of_file(Type::Read, task, &path);

        swap_for_benign(&path);
        consumer.handle_event(event);

        let scans = file_scans(&consumer);
        assert_eq!(scans.len(), 1);
        assert_swap_detected(&scans[0]);
    }

    #[test]
    fn write_event_scan_files_scans_the_written_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, b"").unwrap();
        let (mut consumer, task) = consumer_scanning(".data.path", &path);
        // the probe reads the metadata before the data is written
        let event = file_event_of_file(Type::Write, task, &path);

        fs::write(&path, b"evil").unwrap();
        consumer.handle_event(event);

        let scans = file_scans(&consumer);
        assert_eq!(scans.len(), 1);
        assert_scanned_evil(&scans[0]);
    }

    #[test]
    fn execve_scan_files_detects_a_swapped_interpreter() {
        let dir = tempfile::tempdir().unwrap();
        let (script, interpreter) = (dir.path().join("script"), dir.path().join("interpreter"));
        fs::write(&script, b"#!interpreter").unwrap();
        fs::write(&interpreter, b"evil").unwrap();
        let (mut consumer, task) = consumer_scanning(".data.interpreter.path", &interpreter);
        let mut event = execve_event_of_file(task, &script);
        let EbpfEvent::Execve(e) = &mut event else {
            unreachable!("execve_event_of_file builds an execve");
        };
        e.data.interpreter = kernel_path(&interpreter);

        swap_for_benign(&interpreter);
        consumer.handle_event(event);

        let scans = file_scans(&consumer);
        let interpreter_scans: Vec<_> = scans
            .iter()
            .filter(|scan| scan["data"]["path"] == interpreter.to_str().unwrap())
            .collect();
        assert_eq!(interpreter_scans.len(), 1);
        assert_swap_detected(interpreter_scans[0]);
    }

    #[test]
    fn cloned_exe_scan_files_detects_a_swapped_file() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("exe");
        fs::write(&exe, b"evil").unwrap();
        let (mut consumer, task) = consumer_scanning(".data.exe.path", &exe);
        let mut event = clone_event(task, TaskInfo::default());
        let EbpfEvent::Clone(e) = &mut event else {
            unreachable!("clone_event builds a clone");
        };
        e.data.executable = kernel_path(&exe);
        consumer.handle_event(event);

        // the exe of a later event comes from the process table, seeded by the clone
        swap_for_benign(&exe);
        consumer.handle_event(prctl_event(task));

        let scans = file_scans(&consumer);
        assert_eq!(scans.len(), 2);
        assert_scanned_evil(&scans[0]);
        assert_swap_detected(&scans[1]);
    }

    #[test]
    fn procfs_exe_scan_files_reads_the_file_by_path() {
        let (mut child, mut victim) = spawn_victim();
        let process = procfs::process::Process::new(victim.tgid).unwrap();
        let exe = process.exe().unwrap();
        let (mut consumer, task) = consumer_scanning(".data.exe.path", &exe);
        consumer.set_task_from_procfs(&process).unwrap();
        victim.namespaces.mnt = task.namespaces.mnt;

        consumer.handle_event(prctl_event(victim));
        child.kill().unwrap();
        child.wait().unwrap();

        // with no eBPF metadata to check, the scan neither fails nor asks for it
        let scans = file_scans(&consumer);
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0]["data"]["scan_error"], serde_json::Value::Null);
    }
}
