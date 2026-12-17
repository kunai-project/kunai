use crate::buffer::Buffer;
use crate::consts::PF_KTHREAD;
use crate::creds::Creds;
use crate::errors::ProbeError;
use crate::macros::test_flag;
use crate::option::BpfOption;
use crate::uuid::{ProcUuid, Uuid};
use kunai_macros::{BpfError, StrEnum};

#[cfg(feature = "user")]
mod user;
#[cfg(feature = "user")]
pub use user::*;

#[cfg(target_arch = "bpf")]
mod bpf;

mod events;
pub use events::*;

pub const COMM_SIZE: usize = 16;
pub const COMM_DEFAULT: [i8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub type Nodename = Buffer<65>;

#[derive(BpfError, Clone, Copy)]
pub enum Error {
    #[error("flags field is missing")]
    FlagFieldMissing,
    #[error("pid field is missing")]
    PidFieldMissing,
    #[error("tgid field is missing")]
    TgidFieldMissing,
    #[error("cred field is missing")]
    CredFieldMissing,
    #[error("cred field is missing uid")]
    CredFieldMissingUid,
    #[error("cred field is missing gid")]
    CredFieldMissingGid,
    #[error("cred field is missing cap_effective")]
    CredFieldMissingCapEffective,
    #[error("real_parent field is missing")]
    RealParentFieldMissing,
    #[error("boot time field is missing")]
    BootTimeMissing,
    #[error("group_leader field is missing")]
    GroupLeaderMissing,
    #[error("comm field is missing")]
    CommMissing,
}

impl From<Error> for ProbeError {
    fn from(value: Error) -> Self {
        Self::EventError(value)
    }
}

#[repr(u32)]
#[derive(StrEnum, Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Type {
    #[str("unknown")]
    #[default]
    Unknown = 0,

    // process events
    #[str("execve")]
    Execve,
    #[str("execve_script")]
    ExecveScript,
    // there is hole here on purpose
    // it used to be the spot of task_sched
    // but it didn't aim at being configurable
    #[str("exit")]
    Exit = 4, // we start at 4 as we moved one event type
    #[str("exit_group")]
    ExitGroup,
    #[str("clone")]
    Clone,
    #[str("prctl")]
    Prctl,
    #[str("kill")]
    Kill,
    #[str("ptrace")]
    Ptrace,
    #[str("commit_creds")]
    CommitCreds,
    #[str("creds_tampered")]
    CredsTampered,

    // stuff loaded in kernel
    #[str("init_module")]
    InitModule = 20,
    #[str("bpf_prog_load")]
    BpfProgLoad,
    #[str("bpf_socket_filter")]
    BpfSocketFilter,

    // memory stuffs
    #[str("mprotect_exec")]
    MprotectExec = 40,
    #[str("mmap_exec")]
    MmapExec,

    // networking events
    #[str("connect")]
    Connect = 60,
    #[str("dns_query")]
    DnsQuery,
    #[str("send_data")]
    SendData,

    // filesystem events
    // mount event was id=80
    #[str("read")]
    Read = 81,
    #[str("read_config")]
    ReadConfig,
    #[str("write")]
    Write,
    #[str("write_config")]
    WriteConfig,
    #[str("file_rename")]
    FileRename,
    #[str("file_unlink")]
    FileUnlink,
    #[str("write_close")]
    WriteClose,
    #[str("file_create")]
    FileCreate,

    #[str("io_uring_sqe")]
    IoUringSqe = 100,

    // specific userland events
    // those should never be used in eBPF
    #[str("file_scan")]
    FileScan = 500,

    // Materialize the end of configurable events
    #[str("end_configurable")]
    EndConfigurable = 999,

    // Following events are not configurable but may
    // be filterable

    // !!! Events NOT configurable but filterable

    // error event
    #[str("error")]
    Error,

    // !!! Events NOT configurable and NOT filterable

    // Agent events types are not configurable
    // but must have a fixed id

    // lost events
    #[str("event_loss")]
    Loss = 1100,

    // start event
    #[str("start")]
    Start,

    // specific events which are never displayed
    // do not need a fixed identifier
    #[str("cache_hash")]
    CacheHash,
    #[str("log")]
    Log,
    #[str("thaw_processes")]
    ThawProcesses,
    #[str("user_ns_map")]
    UserNsMap,
    #[str("tcp_chunk")]
    TcpChunk,

    // !!! all new event types must be put before max
    #[str("max")]
    Max,
}

impl Type {
    pub fn is_configurable(&self) -> bool {
        *self > Self::Unknown && *self < Self::EndConfigurable
    }

    pub const fn id(&self) -> u32 {
        *self as u32
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct Namespaces {
    pub mnt: BpfOption<u32>,
    // inode of the creds' user namespace
    pub user: BpfOption<u32>,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct TaskInfo {
    // this flag is used/set in userland only
    pub zombie: bool,
    pub flags: u32,
    pub comm: [u8; COMM_SIZE],
    pub creds: Creds,
    // task group id in kernel or pid in userland
    // when program is single threaded tgid == pid
    pub tgid: i32,
    // task pid -> pid of the thread == thread id
    pub pid: i32,
    // task group uuid -> used to group tasks
    pub tg_uuid: ProcUuid,
    pub namespaces: Namespaces,
    pub start_time: u64,
}

impl TaskInfo {
    #[inline(always)]
    pub fn is_thread_leader(&self) -> bool {
        self.pid == self.tgid
    }

    #[inline(always)]
    pub fn is_kernel_thread(&self) -> bool {
        test_flag!(self.flags, PF_KTHREAD)
    }

    #[inline(always)]
    pub fn set_uuid_random(&mut self, rand: u32) {
        self.tg_uuid.random = rand;
    }

    #[cfg(feature = "user")]
    #[inline(always)]
    pub fn comm_string(&self) -> std::string::String {
        // comm may or may not contain a NUL byte so CStr is not appropriate
        let len = self.comm.iter().position(|&b| b == 0).unwrap_or(COMM_SIZE);
        gene_encoding::escape_invalid_utf8(&self.comm[..len]).into_owned()
    }
}

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct EventInfo {
    pub etype: Type,
    // source process relate information
    pub process: TaskInfo,
    // parent process related information
    pub parent: TaskInfo,
    // event uuid
    pub uuid: Uuid,
    // identify batch number (set in userland)
    pub batch: u64,
    // Time elapsed since system boot in nanoseconds.
    // Does not include time the system was suspended.
    // Set by using bpf_ktime_get_ns()
    pub timestamp: u64,
}

impl EventInfo {
    pub fn set_uuid_random(&mut self, rand: u32) {
        // this is used for final Uuid calculation
        self.process.set_uuid_random(rand);
        self.parent.set_uuid_random(rand);
    }

    pub fn with_type(&mut self, new: Type) {
        self.etype = new
    }

    pub fn batch(&mut self, batch: u64) {
        self.batch = batch
    }
}

#[repr(C)]
pub struct Event<T> {
    // don't move info elsewhere than in the beginning of the struct
    // the decoder relies on that offset to read EventInfo
    pub info: EventInfo,
    pub data: T,
}

impl<T> Event<T> {
    #[inline]
    pub const fn size_of() -> usize {
        core::mem::size_of::<Event<T>>()
    }

    #[inline]
    pub fn ty(&self) -> Type {
        self.info.etype
    }

    #[inline]
    pub fn data_mut(&mut self) -> &mut T {
        &mut self.data
    }

    #[inline]
    pub fn as_ptr(&self) -> *const Event<T> {
        self as *const Event<T>
    }

    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut Event<T> {
        self as *mut Event<T>
    }

    #[inline]
    pub fn encode(&self) -> &[u8] {
        unsafe { self.as_byte_slice() }
    }

    #[inline]
    unsafe fn as_byte_slice(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                (self as *const Self) as *const u8,
                core::mem::size_of::<Event<T>>(),
            )
        }
    }

    #[inline]
    pub fn with_type(mut self, new: Type) -> Self {
        self.info.with_type(new);
        self
    }

    #[inline]
    pub fn batch(&mut self, batch: u64) -> &mut Self {
        self.info.batch(batch);
        self
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_encode_decode() {
        let mut exit = unsafe { std::mem::zeroed::<ExitEvent>() };
        exit.data.error_code = 42;
        exit.info.etype = Type::Exit;

        let b = exit.encode();
        println!("b.len()={}", b.len());

        let EbpfEvent::Exit(d) = EbpfEvent::from_sample(&b[..3], &b[3..]).unwrap() else {
            panic!("wrong event deserialized")
        };

        let info = &d.info;
        assert!(matches!(info.etype, Type::Exit));

        assert_eq!(d.data.error_code, 42);
    }

    #[test]
    fn decode_at_every_wrap_point() {
        let mut execve = unsafe { std::mem::zeroed::<ExecveEvent>() };
        execve.info.etype = Type::Execve;
        for (i, b) in execve.data.argv.buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        execve.data.rc = 0x5a5a_1234;

        let b = execve.encode();
        // a sample wraps at any byte of the ring buffer, header included
        for split in 0..=b.len() {
            let EbpfEvent::Execve(d) = EbpfEvent::from_sample(&b[..split], &b[split..]).unwrap()
            else {
                panic!("wrong event decoded at split={split}")
            };
            assert!(matches!(d.info.etype, Type::Execve), "split={split}");
            assert_eq!(d.data.argv.buf, execve.data.argv.buf, "split={split}");
            assert_eq!(d.data.rc, execve.data.rc, "split={split}");
        }
    }

    #[test]
    fn decode_rejects_truncated_sample() {
        let mut exit = unsafe { std::mem::zeroed::<ExitEvent>() };
        exit.info.etype = Type::Exit;
        let b = exit.encode();
        // the type is readable, but the event misses its last byte,
        // wherever the sample wraps
        let short = &b[..b.len() - 1];
        for split in 0..=short.len() {
            assert!(
                matches!(
                    EbpfEvent::from_sample(&short[..split], &short[split..]),
                    Err(DecoderError::SizeDontMatch)
                ),
                "split={split}"
            );
        }
    }

    #[test]
    fn decode_ignores_bytes_after_event() {
        let mut exit = unsafe { std::mem::zeroed::<ExitEvent>() };
        exit.info.etype = Type::Exit;
        exit.data.error_code = 0x1234_5678_9abc;
        // perf samples are padded, so a sample may be longer than its event
        let mut b = exit.encode().to_vec();
        b.extend_from_slice(&[0xff; 16]);
        for split in 0..=b.len() {
            let EbpfEvent::Exit(d) = EbpfEvent::from_sample(&b[..split], &b[split..]).unwrap()
            else {
                panic!("wrong event decoded at split={split}")
            };
            assert_eq!(d.data.error_code, exit.data.error_code, "split={split}");
        }
    }

    fn task_with_comm(comm: &[u8]) -> TaskInfo {
        let mut ti = TaskInfo::default();
        ti.comm[..comm.len()].copy_from_slice(comm);
        ti
    }

    #[test]
    fn comm_string_escapes_invalid_bytes() {
        let ti = task_with_comm(b"kunai_bad_\xff");
        assert_eq!(ti.comm_string(), "kunai_bad_\\xff");
    }

    #[test]
    fn comm_string_escapes_truncated_multibyte() {
        // the kernel cuts comm at 15 bytes, possibly inside a character
        let ti = task_with_comm(b"aaaaaaaaaaaaaa\xc3");
        assert_eq!(ti.comm_string(), "aaaaaaaaaaaaaa\\xc3");
    }

    #[test]
    fn comm_string_reads_full_buffer_without_nul() {
        let ti = task_with_comm(b"0123456789abcdef");
        assert_eq!(ti.comm_string(), "0123456789abcdef");
    }
}
