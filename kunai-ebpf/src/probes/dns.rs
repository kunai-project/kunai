use super::*;
use aya_ebpf::{cty::c_int, programs::ProbeContext};

use kunai_common::net::{IpProto, SaFamily, SockAddr, SockType, SocketInfo};

const DNS_HEADER_SIZE: usize = 12;
const DNS_PORT: u16 = 53;
// DNS_MAX_PACKET_SIZE bytes fit in a few page fragments
const SKB_FRAGS_READ: usize = 4;
const TCPHDR_SYN: u16 = 0x02;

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
        if_disabled_return!(Type::DnsQuery, ());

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
        event
            .data
            .data
            .fill_from_skb::<SKB_FRAGS_READ>(skb, 0, skb_len)?;
        if event.data.data.len() < skb_len as usize {
            event.data.error = DnsError::TruncatedData;
        }

        pipe_event(ctx, event);

        Ok(())
    }
}

/// Returns true if `sock` is a TCP socket connected to a DNS server port.
#[inline(always)]
unsafe fn is_tcp_dns_sock(sock: co_re::sock) -> ProbeResult<bool> {
    unsafe {
        let si = SocketInfo::try_from(sock)?;
        let is_inet = si.is_family(SaFamily::AF_INET) || si.is_family(SaFamily::AF_INET6);
        // a raw socket can have the TCP protocol and a peer port too
        if !is_inet || !si.is_type(SockType::SOCK_STREAM) || si.proto != IpProto::TCP as u16 {
            return Ok(false);
        }

        let sk_common = core_read_kernel!(sock, sk_common)?;
        let peer = SockAddr::dst_from_sock_common(sk_common)?;
        Ok(peer.port() == DNS_PORT)
    }
}

/// match-proto:v5.0:net/core/datagram.c:int skb_copy_datagram_iter(const struct sk_buff *skb, int offset, struct iov_iter *to, int len)
/// match-proto:latest:net/core/datagram.c:int skb_copy_datagram_iter(const struct sk_buff *skb, int offset, struct iov_iter *to, int len)
#[kprobe(function = "skb_copy_datagram_iter")]
pub fn net_dns_skb_copy_datagram_iter(ctx: ProbeContext) -> u32 {
    if is_current_loader_task() {
        return errors::BPF_PROG_SUCCESS;
    }

    match unsafe { try_skb_copy_datagram_iter(&ctx) } {
        Ok(_) => errors::BPF_PROG_SUCCESS,
        Err(s) => {
            error!(&ctx, s);
            errors::BPF_PROG_FAILURE
        }
    }
}

// tcp_recvmsg copies each received chunk with skb_copy_datagram_iter, in the
// receiving task and under the socket lock. The bytes come from the kernel's
// packet, not from the process's buffer, and userland rebuilds the DNS
// messages from the stream offsets.
unsafe fn try_skb_copy_datagram_iter(ctx: &ProbeContext) -> ProbeResult<()> {
    unsafe {
        if_disabled_return!(Type::DnsQuery, ());

        let skb = co_re::sk_buff::from_ptr(kprobe_arg!(ctx, 0)?);
        let offset: c_int = kprobe_arg!(ctx, 1)?;
        let len: c_int = kprobe_arg!(ctx, 3)?;
        if len <= 0 || offset < 0 {
            return Ok(());
        }

        let sock = core_read_kernel!(skb, sk)?;
        if sock.is_null() || !is_tcp_dns_sock(sock)? {
            return Ok(());
        }

        // same computation as tcp_recvmsg, where a SYN takes one sequence number
        let cb = core_read_kernel!(skb, tcp_cb)?;
        let seq = core_read_kernel!(cb, seq)?;
        let is_syn = core_read_kernel!(cb, tcp_flags)? & TCPHDR_SYN != 0;
        let position = seq.wrapping_add(offset as u32).wrapping_add(is_syn as u32);

        // only the receive queue is read at copied_seq: this excludes the error
        // queue (copies of sent data), the send queue (repair mode), kTLS and
        // peeks at an offset
        let tcp = sock.as_tcp_sock();
        if core_read_kernel!(tcp, copied_seq)? != position {
            return Ok(());
        }

        // rcv_nxt and bytes_received move together, their difference is the
        // sequence number of the first byte of the connection
        let rcv_nxt = core_read_kernel!(tcp, rcv_nxt)?;
        let bytes_received = core_read_kernel!(tcp, bytes_received)?;

        alloc::init()?;
        let event = alloc::alloc_zero::<TcpChunkEvent>()?;
        event.init_from_current_task(Type::TcpChunk)?;

        let sk_common = core_read_kernel!(sock, sk_common)?;
        event.data.socket = SocketInfo::try_from(sock)?;
        event.data.src = SockAddr::src_from_sock_common(sk_common)?;
        event.data.dst = SockAddr::dst_from_sock_common(sk_common)?;
        event.data.sock_id = sock.as_ptr() as u64;
        event.data.stream_start = rcv_nxt.wrapping_sub(bytes_received as u32);
        event.data.stream_offset =
            bytes_received.wrapping_sub(rcv_nxt.wrapping_sub(position) as u64);
        event.data.copied_len = len as u32;
        event
            .data
            .data
            .fill_from_skb::<SKB_FRAGS_READ>(skb, offset as u32, len as u32)?;

        pipe_event(ctx, event);

        Ok(())
    }
}
