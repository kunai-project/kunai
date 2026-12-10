use super::*;

use aya_ebpf::{
    EbpfContext,
    cty::c_int,
    programs::{ProbeContext, RetProbeContext},
};
use co_re::task_struct;
use kunai_common::{
    kprobe::{KProbeEntryContext, ProbeFn},
    net::{SaFamily, SockAddr, SocketInfo},
};

// Both hooks run once the kernel has picked the source address and port,
// and read both ends from the socket, which userland cannot rewrite.

/// Entry only: a blocking connect waits after `tcp_connect` returns, and a
/// kretprobe would hold one instance of its limited pool for the whole wait.
///
/// match-proto:v5.0:net/ipv4/tcp_output.c:int tcp_connect(struct sock *sk)
/// match-proto:latest:net/ipv4/tcp_output.c:int tcp_connect(struct sock *sk)
#[kprobe(function = "tcp_connect")]
pub fn net_tcp_connect(ctx: ProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    match unsafe { try_tcp_connect(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    }
}

unsafe fn try_tcp_connect(ctx: &ProbeContext) -> ProbeResult<()> {
    unsafe {
        if_disabled_return!(Type::Connect, ());

        let sk = co_re::sock::from_ptr(kprobe_arg!(ctx, 0)?);
        pipe_connect_event(ctx, sk)
    }
}

/// match-proto:v5.0:net/ipv4/af_inet.c:int inet_dgram_connect(struct socket *sock, struct sockaddr *uaddr, int addr_len, int flags)
/// match-proto:latest:net/ipv4/af_inet.c:int inet_dgram_connect(struct socket *sock, struct sockaddr_unsized *uaddr, int addr_len, int flags)
#[kprobe(function = "inet_dgram_connect")]
pub fn net_enter_inet_dgram_connect(ctx: ProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    unsafe { ignore_result!(ProbeFn::net_inet_dgram_connect.save_ctx(&ctx)) }
    0
}

/// match-proto:v5.0:net/ipv4/af_inet.c:int inet_dgram_connect(struct socket *sock, struct sockaddr *uaddr, int addr_len, int flags)
/// match-proto:latest:net/ipv4/af_inet.c:int inet_dgram_connect(struct socket *sock, struct sockaddr_unsized *uaddr, int addr_len, int flags)
#[kretprobe(function = "inet_dgram_connect")]
pub fn net_exit_inet_dgram_connect(ctx: RetProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    let rc = match unsafe {
        ProbeFn::net_inet_dgram_connect
            .restore_ctx()
            .map_err(ProbeError::from)
            .and_then(|ent_ctx| try_exit_dgram_connect(ent_ctx, &ctx))
    } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    };
    ignore_result!(unsafe { ProbeFn::net_inet_dgram_connect.clean_ctx() });
    rc
}

unsafe fn try_exit_dgram_connect(
    entry_ctx: &mut KProbeEntryContext,
    exit_ctx: &RetProbeContext,
) -> ProbeResult<()> {
    unsafe {
        if_disabled_return!(Type::Connect, ());

        let rc: c_int = exit_ctx.ret();
        // on failure the socket still holds no destination or the previous one
        if rc != 0 {
            return Ok(());
        }

        let entry_ctx = &entry_ctx.probe_context();

        // a connect to AF_UNSPEC disconnects the socket and also returns 0;
        // the address is always a kernel copy, still alive in the caller
        let address = co_re::sockaddr::from_ptr(kprobe_arg!(entry_ctx, 1)?);
        if core_read_kernel!(address, sa_family)? == SaFamily::AF_UNSPEC as u32 {
            return Ok(());
        }

        let socket = co_re::socket::from_ptr(kprobe_arg!(entry_ctx, 0)?);
        let sk = core_read_kernel!(socket, sk)?;
        pipe_connect_event(exit_ctx, sk)
    }
}

unsafe fn pipe_connect_event<C: EbpfContext>(ctx: &C, sk: co_re::sock) -> ProbeResult<()> {
    unsafe {
        let sk_common = core_read_kernel!(sk, sk_common)?;
        let dst = SockAddr::dst_from_sock_common(sk_common)?;

        alloc::init()?;
        let event = alloc::alloc_zero::<ConnectEvent>()?;

        event.init_from_task(Type::Connect, task_struct::current())?;
        event.data.socket = SocketInfo::try_from(sk)?;
        event.data.src = SockAddr::src_from_sock_common(sk_common)?;
        event.data.dst = dst;

        pipe_event(ctx, event);

        Ok(())
    }
}
