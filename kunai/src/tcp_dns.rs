//! Rebuilds DNS messages from the bytes the kernel copies from a TCP DNS
//! connection to a process.
//!
//! Each message is preceded by its length on 2 bytes (RFC 1035 4.2.2). A
//! connection is framed from its first byte only. A message with bytes not
//! captured is reported truncated, and the connection is given up when a
//! length prefix is not captured: the process controls bytes inside real
//! answers (question name, its own TXT records), so guessing a message
//! boundary would let it forge an answer.

use kunai_common::bpf_events::TcpChunk;
use lru_st::collections::LruHashMap;

use crate::tcp_stream::{BpfTcpStream, Received};

const MAX_STREAMS: usize = 1024;
const MAX_MESSAGE_SIZE: u64 = 4096;
const LENGTH_PREFIX_SIZE: u64 = 2;

#[derive(Debug, PartialEq)]
pub enum DnsMessage {
    Complete(Vec<u8>),
    Truncated,
}

/// Removes the next DNS message from the front of `stream`, `None` until one
/// is fully received.
fn pop_dns_message(stream: &mut BpfTcpStream) -> Option<DnsMessage> {
    let prefix = match stream.peek_exact(LENGTH_PREFIX_SIZE)? {
        Received::Bytes(prefix) => prefix,
        Received::Missing => {
            stream.give_up();
            return None;
        }
    };
    let message_len = u64::from(u16::from_be_bytes([prefix[0], prefix[1]]));
    let framed_len = LENGTH_PREFIX_SIZE + message_len;
    if message_len > MAX_MESSAGE_SIZE {
        stream.discard(framed_len);
        return Some(DnsMessage::Truncated);
    }
    if stream.queued_len() < framed_len {
        return None;
    }

    stream.discard(LENGTH_PREFIX_SIZE);
    match stream.take_exact(message_len)? {
        Received::Bytes(message) => Some(DnsMessage::Complete(message)),
        Received::Missing => Some(DnsMessage::Truncated),
    }
}

/// Pushes `chunk` to `stream` and returns the DNS messages it completes.
fn read_messages(stream: &mut BpfTcpStream, chunk: &TcpChunk) -> Vec<DnsMessage> {
    stream.push(chunk);
    let mut messages = vec![];
    while let Some(message) = pop_dns_message(stream) {
        messages.push(message);
    }
    messages
}

/// Socket, first sequence number and peer: a socket can be reconnected.
type StreamKey = (u64, u32, u128, u16);

pub struct TcpDnsStreams {
    streams: LruHashMap<StreamKey, BpfTcpStream>,
}

impl Default for TcpDnsStreams {
    fn default() -> Self {
        Self {
            streams: LruHashMap::with_max_entries(MAX_STREAMS),
        }
    }
}

impl TcpDnsStreams {
    /// Returns the DNS messages completed by `chunk`.
    pub fn push(&mut self, chunk: &TcpChunk) -> Vec<DnsMessage> {
        let key = (
            chunk.sock_id,
            chunk.stream_start,
            chunk.dst.ip(),
            chunk.dst.port(),
        );
        if let Some(stream) = self.streams.get_mut(&key) {
            return read_messages(stream, chunk);
        }
        // the start of the connection was missed (opened before kunai, or
        // evicted), its message boundaries are unknown
        if chunk.stream_offset != 0 {
            return vec![];
        }

        let mut stream = BpfTcpStream::default();
        let messages = read_messages(&mut stream, chunk);
        self.streams.insert(key, stream);
        messages
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kunai_common::{bpf_events::TCP_CHUNK_MAX_DATA, buffer::Buffer, net::SockAddr};

    const SOCK_ID: u64 = 0xffff_8880_0000_1000;
    const STREAM_START: u32 = 1000;

    fn message(id: u8, size: u64) -> Vec<u8> {
        (0..size).map(|i| id.wrapping_add(i as u8)).collect()
    }

    fn framed(messages: &[&[u8]]) -> Vec<u8> {
        let mut out = vec![];
        for m in messages {
            out.extend_from_slice(&(m.len() as u16).to_be_bytes());
            out.extend_from_slice(m);
        }
        out
    }

    fn chunk(stream_offset: usize, data: &[u8]) -> TcpChunk {
        TcpChunk {
            sock_id: SOCK_ID,
            stream_start: STREAM_START,
            stream_offset: stream_offset as u64,
            copied_len: data.len() as u32,
            data: Buffer::from_bytes(data),
            ..Default::default()
        }
    }

    /// Chunk of `copied_len` bytes of which only `data` was captured.
    fn partial_chunk(stream_offset: usize, data: &[u8], copied_len: usize) -> TcpChunk {
        TcpChunk {
            copied_len: copied_len as u32,
            ..chunk(stream_offset, data)
        }
    }

    /// Pushes `stream` in chunks of `size` bytes.
    fn push_in_chunks(streams: &mut TcpDnsStreams, stream: &[u8], size: usize) -> Vec<DnsMessage> {
        let mut out = vec![];
        for (i, data) in stream.chunks(size).enumerate() {
            out.extend(streams.push(&chunk(i * size, data)));
        }
        out
    }

    #[test]
    fn prefix_and_body_in_separate_chunks() {
        let answer = message(1, 61);
        let stream = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(0, &stream[..2])).is_empty());
        assert_eq!(
            streams.push(&chunk(2, &stream[2..])),
            vec![DnsMessage::Complete(answer)]
        );
    }

    #[test]
    fn small_chunks() {
        let answer = message(1, 61);
        let stream = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        assert_eq!(
            push_in_chunks(&mut streams, &stream, 5),
            vec![DnsMessage::Complete(answer)]
        );
    }

    #[test]
    fn two_messages_in_one_chunk() {
        let (first, second) = (message(1, 40), message(2, 50));
        let stream = framed(&[&first, &second]);
        let mut streams = TcpDnsStreams::default();

        assert_eq!(
            streams.push(&chunk(0, &stream)),
            vec![DnsMessage::Complete(first), DnsMessage::Complete(second)]
        );
    }

    #[test]
    fn message_over_three_chunks() {
        let answer = message(1, 300);
        let stream = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(0, &stream[..100])).is_empty());
        assert!(streams.push(&chunk(100, &stream[100..200])).is_empty());
        assert_eq!(
            streams.push(&chunk(200, &stream[200..])),
            vec![DnsMessage::Complete(answer)]
        );
    }

    #[test]
    fn peeked_then_read_message_is_reported_once() {
        let answer = message(1, 61);
        let stream = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        assert_eq!(
            streams.push(&chunk(0, &stream)),
            vec![DnsMessage::Complete(answer)]
        );
        assert!(streams.push(&chunk(0, &stream)).is_empty());
    }

    #[test]
    fn read_longer_than_previous_peek_completes_message() {
        let answer = message(1, 61);
        let stream = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(0, &stream[..10])).is_empty());
        assert_eq!(
            streams.push(&chunk(0, &stream)),
            vec![DnsMessage::Complete(answer)]
        );
    }

    #[test]
    fn skipped_bytes_truncate_message_and_next_is_framed() {
        // the process skips bytes of a real answer (MSG_TRUNC) to make the
        // rest look like a framed message it controls
        let forged = framed(&[&message(9, 20)]);
        let answer = [message(1, 30), forged.clone()].concat();
        let stream = framed(&[&answer]);
        let forged_offset = stream.len() - forged.len();
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(0, &stream[..2])).is_empty());
        assert_eq!(
            streams.push(&chunk(forged_offset, &forged)),
            vec![DnsMessage::Truncated]
        );

        let next_answer = message(2, 40);
        let next = framed(&[&next_answer]);
        assert_eq!(
            streams.push(&chunk(stream.len(), &next)),
            vec![DnsMessage::Complete(next_answer)]
        );
    }

    #[test]
    fn skipped_prefix_ends_stream() {
        let stream = framed(&[&message(1, 10), &message(2, 10)]);
        let next = framed(&[&message(3, 10)]);
        let mut streams = TcpDnsStreams::default();

        assert_eq!(
            streams.push(&chunk(0, &stream[..12])),
            vec![DnsMessage::Complete(message(1, 10))]
        );
        assert!(streams.push(&chunk(13, &stream[13..])).is_empty());
        assert!(streams.push(&chunk(stream.len(), &next)).is_empty());
    }

    #[test]
    fn pop_waits_for_whole_message() {
        let answer = message(1, 40);
        let bytes = framed(&[&answer]);
        let mut stream = BpfTcpStream::default();

        stream.push(&chunk(0, &bytes[..1]));
        assert_eq!(pop_dns_message(&mut stream), None);
        stream.push(&chunk(1, &bytes[1..20]));
        assert_eq!(pop_dns_message(&mut stream), None);
        stream.push(&chunk(20, &bytes[20..]));
        assert_eq!(
            pop_dns_message(&mut stream),
            Some(DnsMessage::Complete(answer))
        );
        assert_eq!(pop_dns_message(&mut stream), None);
    }

    #[test]
    fn pop_truncates_message_with_missing_bytes_then_frames_next() {
        let next = message(2, 20);
        let bytes = framed(&[&message(1, 100), &next]);
        let mut stream = BpfTcpStream::default();

        stream.push(&partial_chunk(0, &bytes[..50], 102));
        stream.push(&chunk(102, &bytes[102..]));
        assert_eq!(pop_dns_message(&mut stream), Some(DnsMessage::Truncated));
        assert_eq!(
            pop_dns_message(&mut stream),
            Some(DnsMessage::Complete(next))
        );
        assert_eq!(pop_dns_message(&mut stream), None);
    }

    #[test]
    fn pop_gives_up_when_prefix_is_missing() {
        let first = message(1, 10);
        let bytes = framed(&[&first, &message(2, 10)]);
        let mut stream = BpfTcpStream::default();

        stream.push(&chunk(0, &bytes[..12]));
        stream.push(&chunk(13, &bytes[13..]));
        assert_eq!(
            pop_dns_message(&mut stream),
            Some(DnsMessage::Complete(first))
        );
        assert_eq!(pop_dns_message(&mut stream), None);
        assert!(stream.is_broken());
    }

    #[test]
    fn pop_discards_oversized_message_then_frames_next() {
        let next = message(2, 20);
        let bytes = framed(&[&message(1, MAX_MESSAGE_SIZE + 1), &next]);
        let mut stream = BpfTcpStream::default();

        stream.push(&chunk(0, &bytes[..TCP_CHUNK_MAX_DATA]));
        assert_eq!(pop_dns_message(&mut stream), Some(DnsMessage::Truncated));
        assert_eq!(pop_dns_message(&mut stream), None);
        for offset in (TCP_CHUNK_MAX_DATA..bytes.len()).step_by(TCP_CHUNK_MAX_DATA) {
            let end = bytes.len().min(offset + TCP_CHUNK_MAX_DATA);
            stream.push(&chunk(offset, &bytes[offset..end]));
        }
        assert_eq!(
            pop_dns_message(&mut stream),
            Some(DnsMessage::Complete(next))
        );
    }

    #[test]
    fn stream_first_seen_after_its_start_is_ignored() {
        let stream = framed(&[&message(1, 40)]);
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(10, &stream)).is_empty());
    }

    #[test]
    fn new_connection_on_same_socket_starts_new_stream() {
        let old = framed(&[&message(1, 40)]);
        let answer = message(2, 50);
        let new = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(0, &old[..10])).is_empty());
        let new_chunk = TcpChunk {
            stream_start: STREAM_START + 1_000_000,
            ..chunk(0, &new)
        };
        assert_eq!(streams.push(&new_chunk), vec![DnsMessage::Complete(answer)]);
    }

    #[test]
    fn uncaptured_bytes_inside_message_skip_to_next_message() {
        let (large, next) = (message(1, 3000), message(2, 20));
        let large_framed = framed(&[&large]);
        let stream = framed(&[&large, &next]);
        let mut streams = TcpDnsStreams::default();

        let capped = partial_chunk(0, &stream[..TCP_CHUNK_MAX_DATA], large_framed.len());
        assert_eq!(streams.push(&capped), vec![DnsMessage::Truncated]);
        assert_eq!(
            streams.push(&chunk(large_framed.len(), &stream[large_framed.len()..])),
            vec![DnsMessage::Complete(next)]
        );
    }

    #[test]
    fn next_prefix_in_uncaptured_bytes_ends_stream() {
        let stream = framed(&[&message(1, 100), &message(2, 100)]);
        let last = framed(&[&message(3, 10)]);
        let mut streams = TcpDnsStreams::default();

        assert_eq!(
            streams.push(&partial_chunk(0, &stream[..50], stream.len())),
            vec![DnsMessage::Truncated]
        );
        assert!(streams.push(&chunk(stream.len(), &last)).is_empty());
    }

    #[test]
    fn message_over_max_size_is_truncated_and_next_is_framed() {
        let (large, next) = (message(1, MAX_MESSAGE_SIZE + 1), message(2, 20));
        let stream = framed(&[&large, &next]);
        let mut streams = TcpDnsStreams::default();

        assert_eq!(
            push_in_chunks(&mut streams, &stream, TCP_CHUNK_MAX_DATA),
            vec![DnsMessage::Truncated, DnsMessage::Complete(next)]
        );
    }

    #[test]
    fn evicted_stream_is_not_resumed() {
        let stream = framed(&[&message(1, 40)]);
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(0, &stream[..10])).is_empty());
        for sock_id in 0..MAX_STREAMS as u64 {
            let other = TcpChunk {
                sock_id,
                ..chunk(0, &stream[..10])
            };
            streams.push(&other);
        }
        assert!(streams.push(&chunk(10, &stream[10..])).is_empty());
    }

    #[test]
    fn captured_bytes_beyond_copied_ones_are_ignored() {
        let answer = message(1, 61);
        let stream = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        let prefix_only = TcpChunk {
            copied_len: 2,
            ..chunk(0, &stream)
        };
        assert!(streams.push(&prefix_only).is_empty());
        assert_eq!(
            streams.push(&chunk(2, &stream[2..])),
            vec![DnsMessage::Complete(answer)]
        );
    }

    #[test]
    fn overflowing_offset_gives_up() {
        let stream = framed(&[&message(1, 40)]);
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(0, &stream[..10])).is_empty());
        let overflowing = TcpChunk {
            stream_offset: u64::MAX - 1,
            ..chunk(0, &stream[10..])
        };
        assert!(streams.push(&overflowing).is_empty());
        assert!(streams.push(&chunk(10, &stream[10..])).is_empty());
    }

    #[test]
    fn socket_reconnected_to_other_server_starts_new_stream() {
        let old = framed(&[&message(1, 40)]);
        let answer = message(2, 50);
        let new = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        assert!(streams.push(&chunk(0, &old[..10])).is_empty());
        let other_server = TcpChunk {
            dst: SockAddr::new_v4_from_be(u32::from_be_bytes([10, 0, 0, 53]), 53),
            ..chunk(0, &new)
        };
        assert_eq!(
            streams.push(&other_server),
            vec![DnsMessage::Complete(answer)]
        );
    }

    #[test]
    fn uncaptured_bytes_of_oversized_message_are_skipped() {
        let (large, next) = (message(1, MAX_MESSAGE_SIZE + 1), message(2, 20));
        let large_framed = framed(&[&large]);
        let stream = framed(&[&large, &next]);
        let mut streams = TcpDnsStreams::default();

        let capped = partial_chunk(0, &stream[..TCP_CHUNK_MAX_DATA], large_framed.len());
        assert_eq!(streams.push(&capped), vec![DnsMessage::Truncated]);
        assert_eq!(
            streams.push(&chunk(large_framed.len(), &stream[large_framed.len()..])),
            vec![DnsMessage::Complete(next)]
        );
    }

    #[test]
    fn message_of_max_size_is_complete() {
        let answer = message(1, MAX_MESSAGE_SIZE);
        let stream = framed(&[&answer]);
        let mut streams = TcpDnsStreams::default();

        assert_eq!(
            push_in_chunks(&mut streams, &stream, TCP_CHUNK_MAX_DATA),
            vec![DnsMessage::Complete(answer)]
        );
    }
}
