use super::*;
use aya_ebpf::{
    EbpfContext,
    cty::{c_int, c_void, size_t},
    programs::{ProbeContext, RetProbeContext},
};

use kunai_common::{
    co_re::task_struct,
    kprobe::ProbeFn,
    net::{IpProto, SaFamily, SockAddr, SocketInfo},
};

const DNS_HEADER_SIZE: usize = 12;
const DNS_PORT: u16 = 53;
// DNS_MAX_PACKET_SIZE bytes fit in a few page fragments
const SKB_FRAGS_READ: usize = 4;

#[inline(always)]
unsafe fn init_dns_event(
    event: &mut DnsQueryEvent,
    sock: co_re::sock,
    server: SockAddr,
) -> ProbeResult<()> {
    unsafe {
        let sk_common = core_read_kernel!(sock, sk_common)?;

        event.data.socket = SocketInfo::try_from(sock)?;
        event.data.src = SockAddr::src_from_sock_common(sk_common)?;
        event.data.dst = server;
        event.init_from_current_task(Type::DnsQuery)?;

        Ok(())
    }
}

/// match-proto:v5.0:net/ipv4/udp.c:void skb_consume_udp(struct sock *sk, struct sk_buff *skb, int len)
/// match-proto:latest:net/ipv4/udp.c:void skb_consume_udp(struct sock *sk, struct sk_buff *skb, int len)
#[kprobe(function = "skb_consume_udp")]
pub fn net_dns_skb_consume_udp(ctx: ProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    match unsafe { try_skb_consume_udp(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    }
}

// udp_recvmsg and udpv6_recvmsg call skb_consume_udp in the receiving task,
// after the datagram is copied to userland. Server address and payload come
// from the kernel's packet, not from memory the task can rewrite.
unsafe fn try_skb_consume_udp(ctx: &ProbeContext) -> ProbeResult<()> {
    unsafe {
        let sock = co_re::sock::from_ptr(kprobe_arg!(ctx, 0)?);
        let skb = co_re::sk_buff::from_ptr(kprobe_arg!(ctx, 1)?);
        let len: c_int = kprobe_arg!(ctx, 2)?;

        // MSG_PEEK passes a negative length, the datagram is reported once consumed
        if len <= 0 {
            return Ok(());
        }

        let server = SockAddr::src_from_udp_skb(skb)?;
        if server.port() != DNS_PORT {
            return Ok(());
        }

        let skb_len = core_read_kernel!(skb, len)?;
        if skb_len < DNS_HEADER_SIZE as u32 {
            return Ok(());
        }

        alloc::init()?;
        let event = alloc::alloc_zero::<DnsQueryEvent>()?;

        init_dns_event(event, sock, server)?;
        event.data.data.fill_from_skb::<SKB_FRAGS_READ>(skb)?;
        if event.data.data.len() < skb_len as usize {
            event.data.error = DnsError::TruncatedData;
        }

        pipe_event(ctx, event);

        Ok(())
    }
}

/// Returns the socket of `file` if it is a TCP socket connected to a DNS server port.
#[inline(always)]
unsafe fn tcp_dns_sock(file: co_re::file) -> ProbeResult<Option<co_re::sock>> {
    unsafe {
        if !file.is_sock().unwrap_or(false) {
            return Ok(None);
        }

        let socket = co_re::socket::from_ptr(core_read_kernel!(file, private_data)? as *const _);
        let sock = core_read_kernel!(socket, sk)?;
        let si = SocketInfo::try_from(sock)?;

        let is_inet = si.is_family(SaFamily::AF_INET) || si.is_family(SaFamily::AF_INET6);
        if !is_inet || si.proto != IpProto::TCP as u16 {
            return Ok(None);
        }

        let sk_common = core_read_kernel!(sock, sk_common)?;
        let dst = SockAddr::dst_from_sock_common(sk_common)?;
        if dst.port() != DNS_PORT {
            return Ok(None);
        }

        Ok(Some(sock))
    }
}

// The server is the socket peer, set by the kernel. The payload is still read
// from the user buffer, so another thread of the task can rewrite it.
#[inline(always)]
unsafe fn tcp_dns_event<C: EbpfContext>(
    ctx: &C,
    file: co_re::file,
    ubuf: *const c_void,
    size: usize,
    tcp_header: bool,
) -> ProbeResult<()> {
    unsafe {
        if size < DNS_HEADER_SIZE || ubuf.is_null() {
            return Ok(());
        }

        // checked again because the fd may point to another file than at syscall entry
        let Some(sock) = tcp_dns_sock(file)? else {
            return Ok(());
        };

        let sk_common = core_read_kernel!(sock, sk_common)?;
        let server = SockAddr::dst_from_sock_common(sk_common)?;

        alloc::init()?;
        let event = alloc::alloc_zero::<DnsQueryEvent>()?;

        init_dns_event(event, sock, server)?;
        event.data.tcp_header = tcp_header;
        event.data.data.read_user_at(ubuf, size as u32)?;

        pipe_event(ctx, event);

        Ok(())
    }
}

/// match-proto:v5.0:fs/read_write.c:ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)
/// match-proto:latest:fs/read_write.c:ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)
#[kprobe(function = "vfs_read")]
pub fn net_dns_enter_vfs_read(ctx: ProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    match unsafe { try_enter_vfs_read(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    }
}

// many vfs_read ar happening (not only on sockets) so this function
// aims at filtering as much as we can to save only interesting contexts
unsafe fn try_enter_vfs_read(ctx: &ProbeContext) -> ProbeResult<()> {
    unsafe {
        let file = co_re::file::from_ptr(kprobe_arg!(ctx, 0)?);
        let ubuf: *const u8 = kprobe_arg!(ctx, 1)?;
        let count: size_t = kprobe_arg!(ctx, 2)?;

        if ubuf.is_null() || count == 0 || tcp_dns_sock(file)?.is_none() {
            return Ok(());
        }

        // we report saving error as we are going to
        // miss entries later if that is the case
        ProbeFn::dns_vfs_read.save_ctx(ctx)?;

        Ok(())
    }
}

/// match-proto:v5.0:fs/read_write.c:ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)
/// match-proto:latest:fs/read_write.c:ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)
#[kretprobe(function = "vfs_read")]
pub fn net_dns_exit_vfs_read(ctx: RetProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    let rc = match unsafe { try_exit_vfs_read(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    };
    // we cleanup saved entry context
    ignore_result!(unsafe { ProbeFn::dns_vfs_read.clean_ctx() });
    rc
}

unsafe fn try_exit_vfs_read(ctx: &RetProbeContext) -> ProbeResult<()> {
    unsafe {
        // we restore entry context
        let saved_ctx = match ProbeFn::dns_vfs_read.restore_ctx() {
            Ok(ctx) => ctx.probe_context(),
            _ => return Ok(()),
        };

        // rc is also the size of the data read
        let rc: c_int = ctx.ret();
        if rc <= 0 {
            return Ok(());
        }

        let file = co_re::file::from_ptr(kprobe_arg!(&saved_ctx, 0)?);
        let ubuf: *const c_void = kprobe_arg!(&saved_ctx, 1)?;

        if file.is_null() {
            return Err(ProbeError::NullPointer);
        }

        tcp_dns_event(ctx, file, ubuf, rc as usize, true)
    }
}

/// match-proto:v5.0:net/socket.c:int __sys_recvfrom(int fd, void __user *ubuf, size_t size, unsigned int flags, struct sockaddr __user *addr, int __user *addr_len)
/// match-proto:latest:net/socket.c:int __sys_recvfrom(int fd, void __user *ubuf, size_t size, unsigned int flags, struct sockaddr __user *addr, int __user *addr_len)
#[kprobe(function = "__sys_recvfrom")]
pub fn net_dns_enter_sys_recvfrom(ctx: ProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    match unsafe { try_enter_sys_recvfrom(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    }
}

unsafe fn try_enter_sys_recvfrom(ctx: &ProbeContext) -> ProbeResult<()> {
    unsafe {
        let fd: c_int = kprobe_arg!(ctx, 0)?;
        let ubuf: *const u8 = kprobe_arg!(ctx, 1)?;

        let file = task_struct::current()
            .get_fd(fd as usize)
            .ok_or(ProbeError::FileNotFound)?;

        if file.is_null() {
            return Err(ProbeError::NullPointer);
        }

        if ubuf.is_null() || tcp_dns_sock(file)?.is_none() {
            return Ok(());
        }

        ProbeFn::dns_sys_recv_from.save_ctx(ctx)?;

        Ok(())
    }
}

/// match-proto:v5.0:net/socket.c:int __sys_recvfrom(int fd, void __user *ubuf, size_t size, unsigned int flags, struct sockaddr __user *addr, int __user *addr_len)
/// match-proto:latest:net/socket.c:int __sys_recvfrom(int fd, void __user *ubuf, size_t size, unsigned int flags, struct sockaddr __user *addr, int __user *addr_len)
#[kretprobe(function = "__sys_recvfrom")]
pub fn net_dns_exit_sys_recvfrom(ctx: RetProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    let rc = match unsafe { try_exit_sys_recvfrom(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    };
    ignore_result!(unsafe { ProbeFn::dns_sys_recv_from.clean_ctx() });
    rc
}

#[inline(always)]
unsafe fn try_exit_sys_recvfrom(exit_ctx: &RetProbeContext) -> ProbeResult<()> {
    unsafe {
        // we restore entry context
        let ent_probe_ctx = match ProbeFn::dns_sys_recv_from.restore_ctx() {
            Ok(ctx) => ctx.probe_context(),
            _ => return Ok(()),
        };

        // rc is also the size of the data read
        let rc: c_int = exit_ctx.ret();
        if rc <= 0 {
            return Ok(());
        }

        let fd: c_int = kprobe_arg!(ent_probe_ctx, 0)?;
        let ubuf: *const c_void = kprobe_arg!(ent_probe_ctx, 1)?;

        let file = task_struct::current()
            .get_fd(fd as usize)
            .ok_or(ProbeError::FileNotFound)?;

        if file.is_null() {
            return Err(ProbeError::NullPointer);
        }

        tcp_dns_event(exit_ctx, file, ubuf, rc as usize, false)
    }
}

/// match-proto:v5.0:net/socket.c:long __sys_recvmsg(int fd, struct user_msghdr __user *msg, unsigned int flags, bool forbid_cmsg_compat)
/// match-proto:latest:net/socket.c:long __sys_recvmsg(int fd, struct user_msghdr __user *msg, unsigned int flags, bool forbid_cmsg_compat)
#[kprobe(function = "__sys_recvmsg")]
pub fn net_dns_enter_sys_recvmsg(ctx: ProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    match unsafe { try_enter_sys_recvmsg(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    }
}

unsafe fn try_enter_sys_recvmsg(ctx: &ProbeContext) -> ProbeResult<()> {
    unsafe {
        let fd: c_int = kprobe_arg!(ctx, 0)?;

        // here getting file from FdMap always fails
        // so we need to lookup task_struct's files->fd_array
        let file = task_struct::current()
            .get_fd(fd as usize)
            .ok_or(ProbeError::FileNotFound)?;

        // file should not be null
        if file.is_null() {
            return Err(ProbeError::NullPointer);
        }

        if tcp_dns_sock(file)?.is_none() {
            return Ok(());
        }

        // we save context
        ProbeFn::net_dns_sys_recvmsg.save_ctx(ctx)?;

        Ok(())
    }
}

/// match-proto:v5.0:net/socket.c:long __sys_recvmsg(int fd, struct user_msghdr __user *msg, unsigned int flags, bool forbid_cmsg_compat)
/// match-proto:latest:net/socket.c:long __sys_recvmsg(int fd, struct user_msghdr __user *msg, unsigned int flags, bool forbid_cmsg_compat)
#[kretprobe(function = "__sys_recvmsg")]
pub fn net_dns_exit_sys_recvmsg(ctx: RetProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    let rc = match unsafe { try_exit_recvmsg(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    };
    // we cleanup saved entry context
    ignore_result!(unsafe { ProbeFn::net_dns_sys_recvmsg.clean_ctx() });
    rc
}

#[inline(always)]
unsafe fn try_exit_recvmsg(exit_ctx: &RetProbeContext) -> ProbeResult<()> {
    unsafe {
        // we restore saved context
        let saved_ctx = match ProbeFn::net_dns_sys_recvmsg.restore_ctx() {
            Ok(ctx) => ctx.probe_context(),
            _ => return Ok(()),
        };

        // rc is also the size of the data read
        let rc: c_int = exit_ctx.ret();
        if rc <= 0 {
            return Ok(());
        }

        let fd: c_int = kprobe_arg!(saved_ctx, 0)?;

        let file = task_struct::current()
            .get_fd(fd as usize)
            .ok_or(ProbeError::FileNotFound)?;

        // File may be null here. We initially returned an error but it
        // occurred too frequently. Since dns_query events work correctly
        // with null file, we now return Ok. Traffic causing null file is
        // likely unrelated to DNS. Note: we cannot verify traffic type.
        if file.is_null() {
            return Ok(());
        }

        let msg = co_re::user_msghdr::from_ptr(kprobe_arg!(saved_ctx, 1)?);
        let ubuf = core_read_user!(msg, msg_iov, iov_base)?;

        tcp_dns_event(exit_ctx, file, ubuf, rc as usize, false)
    }
}
