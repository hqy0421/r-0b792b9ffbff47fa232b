use crate::codec::frame::{BorrowedFrame, Frame};
use crate::codec::varint::{decode_varint, encode_varint};
use crate::error::{ProtocolError, Result};
use crate::{MAX_DATAGRAM_SIZE, MAX_FRAMES_PER_PACKET, WIRE_VERSION};

const MAGIC: [u8; 2] = *b"SB";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketHeader {
    pub version: u8,
    pub connection_id: u64,
    pub packet_number: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Packet {
    pub header: PacketHeader,
    pub frames: Vec<Frame>,
}

impl Packet {
    pub fn new(connection_id: u64, packet_number: u64, frames: Vec<Frame>) -> Self {
        Self {
            header: PacketHeader {
                version: WIRE_VERSION,
                connection_id,
                packet_number,
            },
            frames,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.frames.len() > MAX_FRAMES_PER_PACKET {
            return Err(ProtocolError::FrameLimitExceeded);
        }
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&MAGIC);
        out.push(self.header.version);
        encode_varint(self.header.connection_id, &mut out);
        encode_varint(self.header.packet_number, &mut out);
        encode_varint(self.frames.len() as u64, &mut out);
        match self.header.version {
            1 => {
                for frame in &self.frames {
                    // Legacy packets have no per-frame envelope. The legacy
                    // decoder therefore relies on each known frame's fields.
                    let mut body = Vec::new();
                    frame.encode_v1(&mut body);
                    out.extend_from_slice(&body);
                }
            }
            2 => {
                for frame in &self.frames {
                    frame.encode_v2(&mut out);
                }
            }
            version => return Err(ProtocolError::UnsupportedVersion(version)),
        }
        if out.len() > MAX_DATAGRAM_SIZE {
            return Err(ProtocolError::InvalidCapture(format!(
                "encoded packet is {} bytes, limit is {MAX_DATAGRAM_SIZE}",
                out.len()
            )));
        }
        Ok(out)
    }

    /// Owned decode used by captures, fixtures and tests. The receive hot
    /// path uses [`PacketBuffer::decode`] instead so stream payloads stay
    /// borrowed inside a reused buffer.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let borrowed = PacketBuffer::view(input)?;
        Ok(Self {
            header: borrowed.header,
            frames: borrowed
                .frames
                .into_iter()
                .map(BorrowedFrame::into_owned)
                .collect(),
        })
    }

    pub fn ack_eliciting(&self) -> bool {
        self.frames.iter().any(Frame::is_ack_eliciting)
    }
}

/// A decoded packet whose variable-length payloads borrow the datagram
/// bytes. It carries no per-stream-frame heap allocations: only metadata
/// whose element count is declared on the wire (ACK ranges) allocates.
pub struct BorrowedPacket<'a> {
    pub header: PacketHeader,
    pub frames: Vec<BorrowedFrame<'a>>,
}

/// Parse a datagram into a zero-copy borrowed packet. Enforces the same
/// magic, version, frame-count and datagram-size guards as the owned
/// decoder so the two paths cannot diverge.
pub fn decode_borrowed(input: &[u8]) -> Result<BorrowedPacket<'_>> {
    BorrowedPacket::parse(input)
}

impl<'a> BorrowedPacket<'a> {
    fn parse(input: &'a [u8]) -> Result<Self> {
        if input.len() > MAX_DATAGRAM_SIZE {
            return Err(ProtocolError::InvalidCapture(format!(
                "datagram is {} bytes, limit is {MAX_DATAGRAM_SIZE}",
                input.len()
            )));
        }
        if input.get(..2) != Some(MAGIC.as_slice()) {
            return Err(ProtocolError::InvalidCapture("missing SB magic".into()));
        }
        let version = *input
            .get(2)
            .ok_or(ProtocolError::Truncated("packet version"))?;
        if !matches!(version, 1 | 2) {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let mut cursor = 3;
        let connection_id = decode_varint(input, &mut cursor)?;
        let packet_number = decode_varint(input, &mut cursor)?;
        let frame_count = decode_varint(input, &mut cursor)? as usize;
        if frame_count > MAX_FRAMES_PER_PACKET {
            return Err(ProtocolError::FrameLimitExceeded);
        }
        let mut frames = Vec::with_capacity(frame_count);
        for _ in 0..frame_count {
            frames.push(if version == 1 {
                BorrowedFrame::decode_v1(input, &mut cursor)?
            } else {
                BorrowedFrame::decode_v2(input, &mut cursor)?
            });
        }
        if cursor != input.len() {
            return Err(ProtocolError::InvalidCapture(format!(
                "{} trailing packet bytes",
                input.len() - cursor
            )));
        }
        Ok(Self {
            header: PacketHeader {
                version,
                connection_id,
                packet_number,
            },
            frames,
        })
    }

    pub fn ack_eliciting(&self) -> bool {
        self.frames.iter().any(BorrowedFrame::is_ack_eliciting)
    }
}

/// Reusable storage for one inbound datagram. Keeping the backing allocation
/// across calls makes receive-side allocation scale with the number of live
/// packet buffers (one per connection) rather than with the number of stream
/// frames. Borrowed frame payloads point into [`Self::bytes`]; therefore any
/// bytes that must survive past the next call have to be promoted to owned
/// storage before the buffer is decoded again.
pub struct PacketBuffer {
    bytes: Vec<u8>,
}

impl Clone for PacketBuffer {
    fn clone(&self) -> Self {
        // A cloned connection starts with a fresh, empty reusable buffer;
        // cloning the in-flight bytes would be pointless because no decoded
        // view ever crosses a connection boundary.
        Self::new()
    }
}

impl std::fmt::Debug for PacketBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketBuffer")
            .field("capacity", &self.bytes.capacity())
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl Default for PacketBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketBuffer {
    pub fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(MAX_DATAGRAM_SIZE),
        }
    }

    /// Copy a datagram into the reusable backing storage, reusing the
    /// existing capacity. Any previously decoded view must have been fully
    /// consumed before calling this.
    pub fn store(&mut self, datagram: &[u8]) {
        self.bytes.clear();
        self.bytes.extend_from_slice(datagram);
    }

    /// Borrow the stored datagram bytes. Parse the returned slice with
    /// [`decode_borrowed`]; the resulting frame payloads keep borrowing this
    /// buffer until the view is dropped.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Decode a packet whose frames borrow this buffer. The returned view
    /// must be fully consumed (retained bytes promoted into stream state)
    /// before the buffer is reused.
    pub fn decode(&mut self, datagram: &[u8]) -> Result<BorrowedPacket<'_>> {
        self.store(datagram);
        // The lifetime is tied to `&self`: the borrow keeps the backing
        // bytes frozen for as long as the decoded packet is in use.
        BorrowedPacket::parse(&self.bytes)
    }

    /// Zero-allocation view over an externally owned byte slice, for callers
    /// (fixtures, capture tools) that already hold the datagram somewhere
    /// stable.
    pub fn view(input: &[u8]) -> Result<BorrowedPacket<'_>> {
        BorrowedPacket::parse(input)
    }

    #[cfg(test)]
    fn capacity_for_test(&self) -> usize {
        self.bytes.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::StreamFrame;

    #[test]
    fn packet_round_trip() {
        let packet = Packet::new(
            55,
            9,
            vec![
                Frame::OpenStream { stream_id: 4 },
                Frame::Stream(StreamFrame {
                    stream_id: 4,
                    offset: 0,
                    fin: true,
                    data: b"hello".to_vec(),
                }),
            ],
        );
        let encoded = packet.encode().unwrap();
        assert_eq!(Packet::decode(&encoded).unwrap(), packet);
    }

    #[test]
    fn buffer_reuse_decodes_successive_packets_without_allocation() {
        let first = Packet::new(1, 0, vec![Frame::Ping]).encode().unwrap();
        let second = Packet::new(
            1,
            1,
            vec![Frame::Stream(StreamFrame {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"reused".to_vec(),
            })],
        )
        .encode()
        .unwrap();
        let mut buffer = PacketBuffer::new();
        let capacity_before = buffer.capacity_for_test();
        let decoded_first = buffer.decode(&first).unwrap();
        assert_eq!(decoded_first.header.packet_number, 0);
        drop(decoded_first);
        let decoded_second = buffer.decode(&second).unwrap();
        assert_eq!(decoded_second.header.packet_number, 1);
        assert!(matches!(
            &decoded_second.frames[0],
            BorrowedFrame::Stream(frame) if frame.data.as_ref() == b"reused"
        ));
        assert_eq!(buffer.capacity_for_test(), capacity_before);
    }

    #[test]
    fn many_small_stream_frames_all_borrow_payloads() {
        // The hot-path guarantee: with one datagram holding many tiny stream
        // frames, every payload stays borrowed and no per-frame allocation is
        // introduced by parsing. Only the frames Vec (sized by the wire frame
        // count) allocates.
        let frames: Vec<Frame> = (0..32)
            .map(|i| {
                Frame::Stream(StreamFrame {
                    stream_id: i as u64 % 4,
                    offset: i as u64,
                    fin: false,
                    data: vec![b'z'; 3],
                })
            })
            .collect();
        let datagram = Packet::new(7, 0, frames.clone()).encode().unwrap();
        let borrowed = decode_borrowed(&datagram).unwrap();
        assert_eq!(borrowed.frames.len(), frames.len());
        for frame in &borrowed.frames {
            match frame {
                BorrowedFrame::Stream(stream) => {
                    assert!(
                        matches!(stream.data, std::borrow::Cow::Borrowed(_)),
                        "stream payload must borrow the packet buffer"
                    );
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        // Owned decode remains available for captures and matches the wire.
        assert_eq!(Packet::decode(&datagram).unwrap().frames, frames);
    }

    #[test]
    fn v1_and_v2_decode_to_the_same_frames() {
        let frames = vec![
            Frame::OpenStream { stream_id: 2 },
            Frame::Stream(StreamFrame {
                stream_id: 2,
                offset: 0,
                fin: true,
                data: b"legacy-stream".to_vec(),
            }),
        ];
        let v1 = Packet {
            header: PacketHeader {
                version: 1,
                connection_id: 37,
                packet_number: 9,
            },
            frames: frames.clone(),
        }
        .encode()
        .unwrap();
        let v2 = Packet::new(37, 9, frames.clone()).encode().unwrap();
        let decoded_v1 = decode_borrowed(&v1).unwrap();
        let decoded_v2 = decode_borrowed(&v2).unwrap();
        assert_eq!(decoded_v1.header.version, 1);
        assert_eq!(decoded_v2.header.version, 2);
        let owned_v1: Vec<Frame> = decoded_v1.frames.into_iter().map(BorrowedFrame::into_owned).collect();
        let owned_v2: Vec<Frame> = decoded_v2.frames.into_iter().map(BorrowedFrame::into_owned).collect();
        assert_eq!(owned_v1, frames);
        assert_eq!(owned_v2, frames);
        assert_eq!(owned_v1, owned_v2);
    }

    #[test]
    fn truncated_stream_data_is_rejected_with_consistent_code_both_versions() {
        // v2's length-prefixed envelope catches the overrun at the frame
        // boundary while v1 reaches the inner stream check; both are
        // truncation errors and expose the same stable close code.
        let frames = vec![Frame::Stream(StreamFrame {
            stream_id: 0,
            offset: 0,
            fin: false,
            data: b"abcdef".to_vec(),
        })];
        let mut codes = Vec::new();
        for version in [1u8, 2] {
            let mut datagram = Packet {
                header: PacketHeader {
                    version,
                    connection_id: 1,
                    packet_number: 0,
                },
                frames: frames.clone(),
            }
            .encode()
            .unwrap();
            // Drop the final payload byte so the declared length overruns.
            datagram.pop();
            let error = Packet::decode(&datagram).unwrap_err();
            assert!(
                matches!(error, ProtocolError::Truncated(_)),
                "version {version}: expected a truncation error, got {error:?}"
            );
            codes.push(error.close_code());
        }
        assert_eq!(codes.len(), 2);
        assert_eq!(codes[0], codes[1]);
    }
}
