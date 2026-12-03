use crate::{
    bpf_events::Event,
    buffer::Buffer,
    net::{SockAddr, SocketInfo},
};

// same cap as DNS_MAX_PACKET_SIZE, a longer copy is captured in part
pub const TCP_CHUNK_MAX_DATA: usize = 2048;

pub type TcpChunkEvent = Event<TcpChunk>;

/// Bytes the kernel copies from a TCP connection to a process, read from the
/// received packet, not from the process's buffer.
#[repr(C)]
#[derive(Debug, Default, Clone)]
pub struct TcpChunk {
    pub socket: SocketInfo,
    pub src: SockAddr,
    /// Socket peer.
    pub dst: SockAddr,
    /// Address of the kernel socket, only used as a map key, never printed.
    pub sock_id: u64,
    /// Index of the first copied byte in the received stream.
    pub stream_offset: u64,
    /// Sequence number of the first byte of the connection, tells apart
    /// connections reusing the same socket.
    pub stream_start: u32,
    /// Number of bytes copied, may exceed `data.len()`.
    pub copied_len: u32,
    /// Captured bytes, a prefix of the copied ones.
    pub data: Buffer<TCP_CHUNK_MAX_DATA>,
}
