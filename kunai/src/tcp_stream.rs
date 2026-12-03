//! Rebuilds the bytes a process receives on a TCP connection from the chunks
//! the kernel copies to it.
//!
//! Every chunk carries its offset in the connection, read from the kernel, so
//! bytes the process received but kunai did not capture (event lost, copy
//! longer than the capture, bytes skipped with `MSG_TRUNC`) keep their exact
//! place in the stream as missing bytes.

use std::collections::VecDeque;

use kunai_common::bpf_events::TcpChunk;

// adjacent segments are merged, so only holes add segments: a real stream has
// a few, many more means a process alternating reads and skips to bloat memory
const MAX_SEGMENTS: usize = 64;

#[derive(Debug, PartialEq)]
pub enum Received {
    Bytes(Vec<u8>),
    /// Some of the bytes were received by the process but not captured.
    Missing,
}

enum Segment {
    Bytes(Vec<u8>),
    Missing(u64),
}

impl Segment {
    fn len(&self) -> u64 {
        match self {
            Segment::Bytes(bytes) => bytes.len() as u64,
            Segment::Missing(count) => *count,
        }
    }

    /// Removes the first `count` bytes, `count` being at most `len()`.
    fn drop_front(&mut self, count: u64) {
        match self {
            Segment::Bytes(bytes) => {
                bytes.drain(..count as usize);
            }
            Segment::Missing(missing) => *missing -= count,
        }
    }

    /// Appends `other` if it is of the same kind, returns false otherwise.
    fn merge(&mut self, other: &Segment) -> bool {
        match (self, other) {
            (Segment::Bytes(bytes), Segment::Bytes(more)) => bytes.extend_from_slice(more),
            (Segment::Missing(count), Segment::Missing(more)) => *count += more,
            _ => return false,
        }
        true
    }
}

#[derive(Default)]
pub struct BpfTcpStream {
    next_offset: u64,
    segments: VecDeque<Segment>,
    queued_len: u64,
    to_discard: u64,
    is_broken: bool,
}

impl BpfTcpStream {
    /// Queues the bytes of `chunk` not queued yet.
    pub fn push(&mut self, chunk: &TcpChunk) {
        if self.is_broken {
            return;
        }
        let Some(end) = chunk.stream_offset.checked_add(chunk.copied_len as u64) else {
            self.give_up();
            return;
        };
        if end <= self.next_offset {
            return;
        }

        // bytes received by the process before this chunk but never seen
        if chunk.stream_offset > self.next_offset {
            self.queue(Segment::Missing(chunk.stream_offset - self.next_offset));
            self.next_offset = chunk.stream_offset;
        }

        let data = chunk.data.as_slice();
        let captured = &data[..data.len().min(chunk.copied_len as usize)];
        // a read after a peek copies again bytes already seen
        let already_seen = (self.next_offset - chunk.stream_offset) as usize;
        let new_bytes = captured.get(already_seen..).unwrap_or(&[]);
        let uncaptured = end - self.next_offset - new_bytes.len() as u64;
        self.next_offset = end;

        self.queue(Segment::Bytes(new_bytes.to_vec()));
        self.queue(Segment::Missing(uncaptured));

        if self.segments.len() > MAX_SEGMENTS {
            self.give_up();
        }
    }

    fn queue(&mut self, mut segment: Segment) {
        let dropped = self.to_discard.min(segment.len());
        segment.drop_front(dropped);
        self.to_discard -= dropped;
        if segment.len() == 0 {
            return;
        }

        self.queued_len += segment.len();
        let is_merged = self
            .segments
            .back_mut()
            .is_some_and(|back| back.merge(&segment));
        if !is_merged {
            self.segments.push_back(segment);
        }
    }

    /// First `count` queued bytes, `None` until `count` bytes are queued.
    pub fn peek_exact(&self, count: u64) -> Option<Received> {
        let mut bytes = Vec::new();
        let mut has_missing = false;
        let mut left = count;
        for segment in &self.segments {
            if left == 0 {
                break;
            }
            let taken = left.min(segment.len());
            match segment {
                Segment::Bytes(data) => bytes.extend_from_slice(&data[..taken as usize]),
                Segment::Missing(_) => has_missing = true,
            }
            left -= taken;
        }

        if left > 0 {
            return None;
        }
        if has_missing {
            return Some(Received::Missing);
        }
        Some(Received::Bytes(bytes))
    }

    /// Number of queued bytes, captured or not.
    pub fn queued_len(&self) -> u64 {
        self.queued_len
    }

    /// Removes the first `count` queued bytes, `None` and nothing removed
    /// until `count` bytes are queued.
    pub fn take_exact(&mut self, count: u64) -> Option<Received> {
        // usual case, the bytes asked for are exactly one read: no copy
        if matches!(self.segments.front(), Some(front @ Segment::Bytes(_)) if front.len() == count)
            && let Some(Segment::Bytes(bytes)) = self.segments.pop_front()
        {
            self.queued_len -= count;
            return Some(Received::Bytes(bytes));
        }

        let taken = self.peek_exact(count)?;
        self.discard(count);
        Some(taken)
    }

    /// Drops `count` bytes: queued ones first, then the next ones pushed.
    pub fn discard(&mut self, count: u64) {
        let mut left = count;
        while left > 0 {
            let Some(front) = self.segments.front_mut() else {
                break;
            };
            let dropped = left.min(front.len());
            front.drop_front(dropped);
            left -= dropped;
            self.queued_len -= dropped;
            if front.len() == 0 {
                self.segments.pop_front();
            }
        }
        self.to_discard += left;
    }

    /// Drops the queue and ignores the next chunks.
    pub fn give_up(&mut self) {
        self.is_broken = true;
        self.segments = VecDeque::new();
        self.queued_len = 0;
        self.to_discard = 0;
    }

    pub fn is_broken(&self) -> bool {
        self.is_broken
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kunai_common::buffer::Buffer;

    fn chunk(stream_offset: u64, data: &[u8]) -> TcpChunk {
        TcpChunk {
            stream_offset,
            copied_len: data.len() as u32,
            data: Buffer::from_bytes(data),
            ..Default::default()
        }
    }

    /// Chunk of `copied_len` bytes of which only `data` was captured.
    fn partial_chunk(stream_offset: u64, data: &[u8], copied_len: u32) -> TcpChunk {
        TcpChunk {
            copied_len,
            ..chunk(stream_offset, data)
        }
    }

    fn bytes(data: &[u8]) -> Option<Received> {
        Some(Received::Bytes(data.to_vec()))
    }

    #[test]
    fn chunks_are_queued_in_order() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"abc"));
        stream.push(&chunk(3, b"de"));

        assert_eq!(stream.peek_exact(5), bytes(b"abcde"));
        assert_eq!(stream.peek_exact(6), None);
    }

    #[test]
    fn peek_exact_does_not_consume() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"abc"));

        assert_eq!(stream.peek_exact(2), bytes(b"ab"));
        assert_eq!(stream.peek_exact(3), bytes(b"abc"));
    }

    #[test]
    fn overlapping_chunk_queues_only_new_bytes() {
        // a read after a peek copies again bytes already seen
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"abc"));
        stream.push(&chunk(0, b"abcdef"));

        assert_eq!(stream.peek_exact(6), bytes(b"abcdef"));
        assert_eq!(stream.peek_exact(7), None);
    }

    #[test]
    fn chunk_already_seen_is_ignored() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"abc"));
        stream.push(&chunk(1, b"b"));

        assert_eq!(stream.peek_exact(3), bytes(b"abc"));
        assert_eq!(stream.peek_exact(4), None);
    }

    #[test]
    fn uncaptured_tail_is_missing() {
        let mut stream = BpfTcpStream::default();
        stream.push(&partial_chunk(0, b"abc", 5));

        assert_eq!(stream.peek_exact(3), bytes(b"abc"));
        assert_eq!(stream.peek_exact(4), Some(Received::Missing));
        assert_eq!(stream.peek_exact(5), Some(Received::Missing));
        assert_eq!(stream.peek_exact(6), None);
    }

    #[test]
    fn captured_bytes_beyond_copied_ones_are_ignored() {
        let mut stream = BpfTcpStream::default();
        stream.push(&partial_chunk(0, b"abcd", 2));

        assert_eq!(stream.peek_exact(2), bytes(b"ab"));
        assert_eq!(stream.peek_exact(3), None);
    }

    #[test]
    fn hole_between_chunks_is_missing() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"ab"));
        stream.push(&chunk(4, b"ef"));

        assert_eq!(stream.peek_exact(2), bytes(b"ab"));
        assert_eq!(stream.peek_exact(6), Some(Received::Missing));
        stream.discard(4);
        assert_eq!(stream.peek_exact(2), bytes(b"ef"));
    }

    #[test]
    fn discard_drops_queued_bytes() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"abcdef"));
        stream.discard(2);

        assert_eq!(stream.peek_exact(4), bytes(b"cdef"));
        assert_eq!(stream.peek_exact(5), None);
    }

    #[test]
    fn discard_drops_bytes_not_pushed_yet() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"ab"));
        stream.discard(5);

        assert_eq!(stream.peek_exact(1), None);
        stream.push(&chunk(2, b"cdefg"));
        assert_eq!(stream.peek_exact(2), bytes(b"fg"));
        assert_eq!(stream.peek_exact(3), None);
    }

    #[test]
    fn discard_across_missing_bytes() {
        let mut stream = BpfTcpStream::default();
        stream.push(&partial_chunk(0, b"ab", 6));
        stream.push(&chunk(6, b"gh"));

        stream.discard(4);
        assert_eq!(stream.peek_exact(2), Some(Received::Missing));
        stream.discard(2);
        assert_eq!(stream.peek_exact(2), bytes(b"gh"));
    }

    #[test]
    fn take_exact_whole_segments() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"ab"));
        stream.push(&chunk(2, b"cdef"));

        assert_eq!(stream.take_exact(2), bytes(b"ab"));
        assert_eq!(stream.take_exact(4), bytes(b"cdef"));
        assert_eq!(stream.queued_len(), 0);
    }

    #[test]
    fn take_exact_part_of_segment() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"abcdef"));

        assert_eq!(stream.take_exact(2), bytes(b"ab"));
        assert_eq!(stream.take_exact(4), bytes(b"cdef"));
        assert_eq!(stream.queued_len(), 0);
    }

    #[test]
    fn take_exact_across_segments() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"ab"));
        stream.push(&chunk(2, b"cd"));

        assert_eq!(stream.take_exact(3), bytes(b"abc"));
        assert_eq!(stream.peek_exact(1), bytes(b"d"));
        assert_eq!(stream.queued_len(), 1);
    }

    #[test]
    fn take_exact_removes_missing_bytes() {
        let mut stream = BpfTcpStream::default();
        stream.push(&partial_chunk(0, b"ab", 4));
        stream.push(&chunk(4, b"ef"));

        assert_eq!(stream.take_exact(3), Some(Received::Missing));
        assert_eq!(stream.take_exact(1), Some(Received::Missing));
        assert_eq!(stream.take_exact(2), bytes(b"ef"));
    }

    #[test]
    fn take_exact_more_than_queued_removes_nothing() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"abc"));

        assert_eq!(stream.take_exact(4), None);
        assert_eq!(stream.take_exact(3), bytes(b"abc"));
    }

    #[test]
    fn queued_len_counts_missing_bytes() {
        let mut stream = BpfTcpStream::default();
        stream.push(&partial_chunk(0, b"ab", 5));
        assert_eq!(stream.queued_len(), 5);

        stream.push(&chunk(7, b"hi"));
        assert_eq!(stream.queued_len(), 9);

        stream.discard(3);
        assert_eq!(stream.queued_len(), 6);
    }

    #[test]
    fn overflowing_offset_breaks_stream() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"ab"));
        stream.push(&chunk(u64::MAX - 1, b"cd"));

        assert!(stream.is_broken());
        stream.push(&chunk(2, b"cd"));
        assert_eq!(stream.peek_exact(1), None);
    }

    #[test]
    fn given_up_stream_drops_queue_and_next_chunks() {
        let mut stream = BpfTcpStream::default();
        stream.push(&chunk(0, b"ab"));
        stream.give_up();

        assert!(stream.is_broken());
        assert_eq!(stream.peek_exact(1), None);
        assert_eq!(stream.queued_len(), 0);
        stream.push(&chunk(2, b"cd"));
        assert_eq!(stream.peek_exact(1), None);
    }

    #[test]
    fn one_byte_chunks_are_merged() {
        const ONE_BYTE_READS: u64 = 4096;
        let mut stream = BpfTcpStream::default();
        for offset in 0..ONE_BYTE_READS {
            stream.push(&chunk(offset, b"a"));
        }

        assert_eq!(stream.segments.len(), 1);
        assert_eq!(stream.queued_len(), ONE_BYTE_READS);
    }

    #[test]
    fn consecutive_holes_are_merged() {
        let mut stream = BpfTcpStream::default();
        // uncaptured tail, then a hole, then a chunk with nothing captured
        stream.push(&partial_chunk(0, b"ab", 4));
        stream.push(&partial_chunk(6, b"", 2));

        assert_eq!(stream.segments.len(), 2);
        assert_eq!(stream.queued_len(), 8);
        assert_eq!(stream.peek_exact(2), bytes(b"ab"));
        assert_eq!(stream.peek_exact(8), Some(Received::Missing));
    }

    #[test]
    fn stream_with_too_many_holes_is_given_up() {
        // far above any segment cap a real DNS answer needs
        const ALTERNATIONS: u64 = 1000;
        let mut stream = BpfTcpStream::default();
        // one byte read, one byte skipped with MSG_TRUNC, over and over
        for i in 0..ALTERNATIONS {
            stream.push(&chunk(i * 2, b"a"));
        }

        assert!(stream.is_broken());
    }
}
