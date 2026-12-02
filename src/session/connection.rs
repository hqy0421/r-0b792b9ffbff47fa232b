use crate::codec::{BorrowedFrame, Frame, Packet, PacketBuffer};
use crate::error::{ProtocolError, Result};
use crate::flow::{ConnectionSendFlow, ReceiveCredit};
use crate::loss::{LossRecovery, SentFrame, SentPacket};
use crate::ranges::AckState;
use crate::session::config::SessionConfig;
use crate::session::event::ConnectionEvent;
use crate::stream::{RecvStream, SendStream};
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectionState {
    Active,
    Draining { code: u64, reason: String },
    Closed { code: u64, reason: String },
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConnectionStats {
    pub packets_sent: u64,
    pub packets_received: u64,
    pub packets_lost: u64,
    pub packets_acked: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub unique_stream_bytes_received: u64,
    pub duplicate_stream_bytes_received: u64,
    pub retransmitted_stream_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamRead {
    pub data: Vec<u8>,
    pub finished: bool,
    pub reset_code: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Connection {
    id: u64,
    config: SessionConfig,
    state: ConnectionState,
    next_packet_number: u64,
    next_stream_id: u64,
    send_streams: BTreeMap<u64, SendStream>,
    recv_streams: BTreeMap<u64, RecvStream>,
    send_flow: ConnectionSendFlow,
    receive_flow: ReceiveCredit,
    ack_state: AckState,
    loss: LossRecovery,
    /// Reusable inbound datagram storage. Decoded frames borrow its bytes,
    /// so receive-side allocations scale with connections rather than frames.
    receive_buffer: PacketBuffer,
    control_queue: VecDeque<Frame>,
    stream_round_robin: VecDeque<u64>,
    events: VecDeque<ConnectionEvent>,
    stats: ConnectionStats,
}

/// One validated-but-not-yet-committed frame effect. [`Self::Batch`] carries
/// the accumulated receive-stream, credit, stats and event changes and is
/// always the first entry; the remaining entries replay control-frame and
/// loss-ledger effects in wire order. Open/stream/reset receive effects are
/// fully represented inside `Batch` and need no entry of their own.
enum StagedFrame {
    /// Deferred insertion into the packet acknowledgement history.
    Observe {
        packet_number: u64,
        now_micros: u64,
    },
    Batch {
        stream_staging: BTreeMap<u64, RecvStream>,
        credit: ReceiveCredit,
        events: Vec<ConnectionEvent>,
        unique_bytes: u64,
        duplicate_bytes: u64,
    },
    Ping,
    Ack {
        ack: crate::codec::AckFrame,
        now_micros: u64,
    },
    MaxData {
        maximum: u64,
    },
    MaxStreamData {
        stream_id: u64,
        maximum: u64,
    },
    StopSending {
        stream_id: u64,
        code: u64,
    },
    ConnectionClose {
        code: u64,
        reason: String,
    },
}

impl Connection {
    pub fn new(id: u64, config: SessionConfig) -> Self {
        Self {
            id,
            next_packet_number: 0,
            next_stream_id: 0,
            send_streams: BTreeMap::new(),
            recv_streams: BTreeMap::new(),
            send_flow: ConnectionSendFlow::new(
                config.connection_send_limit,
                config.stream_send_limit,
            ),
            receive_flow: ReceiveCredit::new(
                config.connection_receive_window,
                config.stream_receive_window,
            ),
            ack_state: AckState::new(
                config.maximum_packet_ranges,
                config.maximum_ack_ranges,
            ),
            loss: LossRecovery::new(config.initial_rtt_micros),
            state: ConnectionState::Active,
            receive_buffer: PacketBuffer::new(),
            control_queue: VecDeque::new(),
            stream_round_robin: VecDeque::new(),
            events: VecDeque::new(),
            stats: ConnectionStats::default(),
            config,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn state(&self) -> &ConnectionState {
        &self.state
    }

    pub fn stats(&self) -> &ConnectionStats {
        &self.stats
    }

    pub fn open_stream(&mut self) -> Result<u64> {
        self.ensure_active()?;
        let stream_id = self.next_stream_id;
        self.next_stream_id += 1;
        self.ensure_send_stream(stream_id);
        self.control_queue
            .push_back(Frame::OpenStream { stream_id });
        self.events
            .push_back(ConnectionEvent::StreamOpened { stream_id });
        Ok(stream_id)
    }

    pub fn write_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<Range<u64>> {
        self.ensure_active()?;
        Ok(self.ensure_send_stream(stream_id).write(data)?)
    }

    pub fn finish_stream(&mut self, stream_id: u64) -> Result<u64> {
        self.ensure_active()?;
        self.ensure_send_stream(stream_id).finish()
    }

    pub fn reset_stream(&mut self, stream_id: u64, code: u64) -> Result<()> {
        self.ensure_active()?;
        let final_size = self.ensure_send_stream(stream_id).reset(code)?;
        self.control_queue.push_back(Frame::ResetStream {
            stream_id,
            code,
            final_size,
        });
        Ok(())
    }

    pub fn stop_sending(&mut self, stream_id: u64, code: u64) -> Result<()> {
        self.ensure_active()?;
        self.control_queue
            .push_back(Frame::StopSending { stream_id, code });
        Ok(())
    }

    pub fn close(&mut self, code: u64, reason: impl Into<String>) {
        let reason = reason.into();
        if matches!(self.state, ConnectionState::Active) {
            self.state = ConnectionState::Draining {
                code,
                reason: reason.clone(),
            };
            self.control_queue
                .push_back(Frame::ConnectionClose { code, reason });
        }
    }

    pub fn poll_transmit(&mut self, now_micros: u64) -> Result<Option<Vec<u8>>> {
        if matches!(self.state, ConnectionState::Closed { .. }) {
            return Ok(None);
        }

        if self.loss.take_probe(now_micros) && self.control_queue.is_empty() {
            self.control_queue.push_back(Frame::Ping);
        }

        let packet_number = self.next_packet_number;
        let mut frames = Vec::new();
        let mut sent_frames = Vec::new();
        let mut stream_reservation = None;

        if let Some(ack) = self.ack_state.build(now_micros) {
            frames.push(Frame::Ack(ack));
        }
        while frames.len() < 4 {
            let Some(frame) = self.control_queue.pop_front() else {
                break;
            };
            sent_frames.push(SentFrame::Control {
                key: control_key(&frame),
            });
            frames.push(frame);
        }

        if frames.len() < 4 {
            let candidates = self.stream_round_robin.len();
            for _ in 0..candidates {
                let Some(stream_id) = self.stream_round_robin.pop_front() else {
                    break;
                };
                self.stream_round_robin.push_back(stream_id);
                let fresh_credit = self.send_flow.available_for(stream_id);
                let maximum_payload = self.config.maximum_datagram_size.saturating_sub(128);
                let prepared = self
                    .send_streams
                    .get_mut(&stream_id)
                    .and_then(|stream| stream.prepare(maximum_payload, fresh_credit));
                let Some(prepared) = prepared else {
                    continue;
                };
                if prepared.fresh_bytes > 0 {
                    match self.send_flow.reserve(stream_id, prepared.fresh_bytes) {
                        Ok(reservation) => stream_reservation = Some(reservation),
                        Err(error) => {
                            self.send_streams
                                .get_mut(&stream_id)
                                .expect("selected stream exists")
                                .on_lost(
                                    prepared.frame.offset
                                        ..prepared.frame.offset + prepared.frame.data.len() as u64,
                                    prepared.frame.fin,
                                )?;
                            return Err(error);
                        }
                    }
                }
                if prepared.retransmission {
                    self.stats.retransmitted_stream_bytes += prepared.frame.data.len() as u64;
                }
                let range = prepared.frame.offset
                    ..prepared.frame.offset + prepared.frame.data.len() as u64;
                sent_frames.push(SentFrame::Stream {
                    stream_id,
                    range: range.clone(),
                    fin: prepared.frame.fin,
                });
                frames.push(Frame::Stream(prepared.frame));
                break;
            }
        }

        if frames.is_empty() {
            return Ok(None);
        }
        let packet = Packet::new(self.id, packet_number, frames);
        let encoded = match packet.encode() {
            Ok(encoded) => encoded,
            Err(error) => {
                if let Some(reservation) = stream_reservation {
                    self.send_flow.rollback(reservation)?;
                }
                for sent in sent_frames {
                    self.restore_lost_frame(sent)?;
                }
                return Err(error);
            }
        };
        if let Some(reservation) = stream_reservation {
            self.send_flow.commit(reservation)?;
        }
        self.next_packet_number += 1;
        self.stats.packets_sent += 1;
        self.stats.bytes_sent += encoded.len() as u64;
        self.loss.on_packet_sent(SentPacket {
            packet_number,
            sent_at_micros: now_micros,
            bytes: encoded.len(),
            ack_eliciting: packet.ack_eliciting(),
            frames: sent_frames,
            probe: packet.frames.iter().any(|frame| matches!(frame, Frame::Ping)),
        })?;
        if let ConnectionState::Draining { code, reason } = self.state.clone() {
            if packet
                .frames
                .iter()
                .any(|frame| matches!(frame, Frame::ConnectionClose { .. }))
            {
                self.state = ConnectionState::Closed { code, reason };
            }
        }
        Ok(Some(encoded))
    }

    pub fn receive_datagram(&mut self, datagram: &[u8], now_micros: u64) -> Result<()> {
        self.ensure_not_closed()?;
        // Copy the datagram into the reusable buffer (the single per-packet
        // allocation, reused across calls), then parse a zero-copy view. No
        // stream payload is copied while parsing. The view borrows only the
        // buffer field, so the rest of `self` stays available for staging.
        self.receive_buffer.store(datagram);
        let packet = crate::codec::decode_borrowed(self.receive_buffer.bytes())?;
        if packet.header.connection_id != self.id {
            return Err(ProtocolError::ConnectionIdMismatch {
                expected: self.id,
                received: packet.header.connection_id,
            });
        }

        // Duplicate datagrams short-circuit before any frame work, using a
        // pure lookup so the packet history is not mutated yet.
        let ack_eliciting = packet.ack_eliciting();
        let duplicate = ack_eliciting
            && self
                .ack_state
                .is_observed(packet.header.packet_number);
        self.stats.packets_received += 1;
        self.stats.bytes_received += datagram.len() as u64;
        if duplicate {
            return Ok(());
        }

        // Phase one: validate every frame against staged state. Nothing the
        // frames touch is committed here, so a failure on frame N leaves the
        // stream, credit, packet-history and connection state of frames 0..N
        // untouched. The free function borrows only the non-buffer fields,
        // leaving the packet's borrow of the receive_buffer alive.
        let Connection {
            config,
            recv_streams,
            receive_flow,
            send_streams,
            ..
        } = self;
        let mut staged = stage_frames(
            &packet,
            now_micros,
            config,
            recv_streams,
            receive_flow,
            send_streams,
        )?;

        // Carry the deferred packet-history observation into the atomic
        // commit so it is recorded together with the frame effects.
        if ack_eliciting {
            staged.insert(
                0,
                StagedFrame::Observe {
                    packet_number: packet.header.packet_number,
                    now_micros,
                },
            );
        }

        // Phase two: all frames validated. Commit the staged effects in
        // order. The packet buffer cannot be reused until this method
        // returns, and every retained byte has by now been promoted into
        // owned stream storage.
        self.commit_staged(staged)?;
        Ok(())
    }

    pub fn read_stream(&mut self, stream_id: u64, maximum: usize) -> Result<StreamRead> {
        let Some(stream) = self.recv_streams.get_mut(&stream_id) else {
            return Ok(StreamRead {
                data: Vec::new(),
                finished: false,
                reset_code: None,
            });
        };
        let data = stream.read(maximum)?;
        if !data.is_empty() {
            let update = self.receive_flow.on_consumed(stream_id, data.len() as u64)?;
            if let Some(maximum) = update.connection_maximum {
                self.control_queue.push_back(Frame::MaxData { maximum });
                self.events.push_back(ConnectionEvent::CreditRaised {
                    stream_id: None,
                    maximum,
                });
            }
            if let Some((stream_id, maximum)) = update.stream_maximum {
                self.control_queue
                    .push_back(Frame::MaxStreamData { stream_id, maximum });
                self.events.push_back(ConnectionEvent::CreditRaised {
                    stream_id: Some(stream_id),
                    maximum,
                });
            }
        }
        Ok(StreamRead {
            data,
            finished: stream.finished(),
            reset_code: stream.reset_code(),
        })
    }

    pub fn drain_events(&mut self) -> Vec<ConnectionEvent> {
        self.events.drain(..).collect()
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.loss.next_deadline()
    }

    pub fn stream_ids(&self) -> Vec<u64> {
        self.recv_streams
            .keys()
            .chain(self.send_streams.keys())
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn in_flight_packets(&self) -> usize {
        self.loss.in_flight_packets()
    }

    /// Apply a fully validated datagram. Every operation here was checked
    /// during staging; an error from replay indicates an internal
    /// inconsistency rather than peer input, but it is propagated so callers
    /// never observe a silently half-committed datagram.
    fn commit_staged(&mut self, staged: Vec<StagedFrame>) -> Result<()> {
        for frame in staged {
            match frame {
                StagedFrame::Observe {
                    packet_number,
                    now_micros,
                } => {
                    // Freshness was established during the pre-staging
                    // duplicate lookup; the insert cannot error here for
                    // range-budget reasons that validation did not already
                    // surface, but any error is propagated rather than
                    // swallowed.
                    self.ack_state.observe(packet_number, now_micros)?;
                }
                StagedFrame::Batch {
                    stream_staging,
                    credit,
                    events,
                    unique_bytes,
                    duplicate_bytes,
                } => {
                    self.receive_flow = credit;
                    for (stream_id, stream) in stream_staging {
                        self.recv_streams.insert(stream_id, stream);
                    }
                    self.stats.unique_stream_bytes_received += unique_bytes;
                    self.stats.duplicate_stream_bytes_received += duplicate_bytes;
                    for event in events {
                        self.events.push_back(event);
                    }
                }
                StagedFrame::Ping => {}
                StagedFrame::Ack { ack, now_micros } => {
                    let outcome = self.loss.on_ack(&ack, now_micros)?;
                    self.apply_ack_outcome(outcome)?;
                }
                StagedFrame::MaxData { maximum } => {
                    self.send_flow.update_connection_maximum(maximum);
                }
                StagedFrame::MaxStreamData { stream_id, maximum } => {
                    self.send_flow.update_stream_maximum(stream_id, maximum);
                }
                StagedFrame::StopSending { stream_id, code } => {
                    // Replay the validated reset, then queue the response.
                    let final_size = self.ensure_send_stream(stream_id).reset(code)?;
                    self.control_queue.push_back(Frame::ResetStream {
                        stream_id,
                        code,
                        final_size,
                    });
                }
                StagedFrame::ConnectionClose { code, reason } => {
                    self.state = ConnectionState::Closed { code, reason: reason.clone() };
                    self.events
                        .push_back(ConnectionEvent::ConnectionClosed { code, reason });
                }
            }
        }
        Ok(())
    }

    fn apply_ack_outcome(&mut self, outcome: crate::loss::AckOutcome) -> Result<()> {
        for packet in outcome.newly_acked {
            self.stats.packets_acked += 1;
            self.events.push_back(ConnectionEvent::PacketAcknowledged {
                packet_number: packet.packet_number,
            });
            for frame in packet.frames {
                if let SentFrame::Stream {
                    stream_id,
                    range,
                    fin,
                } = frame
                {
                    if let Some(stream) = self.send_streams.get_mut(&stream_id) {
                        stream.on_acked(range.clone(), fin)?;
                        self.events.push_back(
                            ConnectionEvent::StreamDataAcknowledged { stream_id, range },
                        );
                    }
                }
            }
        }
        for packet in outcome.newly_lost {
            self.stats.packets_lost += 1;
            self.events
                .push_back(ConnectionEvent::PacketLost {
                    packet_number: packet.packet_number,
                });
            for frame in packet.frames {
                self.restore_lost_frame(frame)?;
            }
        }
        Ok(())
    }

    fn ensure_send_stream(&mut self, stream_id: u64) -> &mut SendStream {
        self.send_flow.ensure_stream(stream_id);
        if !self.stream_round_robin.contains(&stream_id) {
            self.stream_round_robin.push_back(stream_id);
        }
        self.send_streams
            .entry(stream_id)
            .or_insert_with(|| SendStream::new(stream_id))
    }

    fn restore_lost_frame(&mut self, frame: SentFrame) -> Result<()> {
        match frame {
            SentFrame::Stream {
                stream_id,
                range,
                fin,
            } => self.ensure_send_stream(stream_id).on_lost(range, fin),
            SentFrame::Control { key } => {
                if key != "ack" {
                    // Control frames are idempotent absolute updates. Recreate
                    // only frames whose semantic payload is encoded in the key.
                    if let Some(frame) = parse_control_key(&key) {
                        self.control_queue.push_back(frame);
                    }
                }
                Ok(())
            }
        }
    }

    fn ensure_active(&self) -> Result<()> {
        match &self.state {
            ConnectionState::Active => Ok(()),
            ConnectionState::Draining { code, reason }
            | ConnectionState::Closed { code, reason } => Err(ProtocolError::ConnectionClosed {
                code: *code,
                reason: reason.clone(),
            }),
        }
    }

    fn ensure_not_closed(&self) -> Result<()> {
        match &self.state {
            ConnectionState::Closed { code, reason } => Err(ProtocolError::ConnectionClosed {
                code: *code,
                reason: reason.clone(),
            }),
            _ => Ok(()),
        }
    }
}

/// Fetches the staged working copy of a receive stream, seeding it from the
/// live stream (or a fresh stream) on first touch within a datagram.
fn ensure_staged_recv<'a>(
    staging: &'a mut BTreeMap<u64, RecvStream>,
    recv_streams: &BTreeMap<u64, RecvStream>,
    stream_id: u64,
    maximum_ranges: usize,
    maximum_hole_bytes: u64,
) -> &'a mut RecvStream {
    if !staging.contains_key(&stream_id) {
        let seed = recv_streams
            .get(&stream_id)
            .cloned()
            .unwrap_or_else(|| {
                RecvStream::new(stream_id, maximum_ranges, maximum_hole_bytes)
            });
        staging.insert(stream_id, seed);
    }
    staging
        .get_mut(&stream_id)
        .expect("staged stream was just inserted")
}

/// Free-function form of the staging phase. Taking each touched connection
/// field as a separate reference lets the packet keep borrowing the packet
/// buffer while the working state is built from the other fields.
fn stage_frames<'a>(
    packet: &crate::codec::BorrowedPacket<'a>,
    now_micros: u64,
    config: &SessionConfig,
    recv_streams: &BTreeMap<u64, RecvStream>,
    receive_flow: &ReceiveCredit,
    send_streams: &BTreeMap<u64, SendStream>,
) -> Result<Vec<StagedFrame>> {
    let mut staged_frames: Vec<StagedFrame> = Vec::with_capacity(packet.frames.len());
    // Working copies of streams touched by this datagram, keyed by id.
    // Cloning happens at most once per touched stream per datagram, never
    // per frame.
    let mut stream_staging: BTreeMap<u64, RecvStream> = BTreeMap::new();
    let mut credit = receive_flow.clone();
    let mut pending_events: Vec<ConnectionEvent> = Vec::new();
    let mut unique_total = 0_u64;
    let mut duplicate_total = 0_u64;

    for frame in &packet.frames {
        match frame {
            BorrowedFrame::Ping => staged_frames.push(StagedFrame::Ping),
            BorrowedFrame::Ack(ack) => {
                // Pure validation against the sent-packet ledger, which is
                // mutated only at commit time, so a later frame failing
                // validation rolls this ACK back as well.
                LossRecovery::validate_ack(ack)?;
                staged_frames.push(StagedFrame::Ack {
                    ack: ack.clone(),
                    now_micros,
                });
            }
            BorrowedFrame::OpenStream { stream_id } => {
                ensure_staged_recv(
                    &mut stream_staging,
                    recv_streams,
                    *stream_id,
                    config.maximum_stream_ranges,
                    config.maximum_hole_bytes,
                );
                pending_events.push(ConnectionEvent::StreamOpened {
                    stream_id: *stream_id,
                });
            }
            BorrowedFrame::Stream(frame) => {
                let stream_id = frame.stream_id;
                let stream = ensure_staged_recv(
                    &mut stream_staging,
                    recv_streams,
                    stream_id,
                    config.maximum_stream_ranges,
                    config.maximum_hole_bytes,
                );
                // `ingest` promotes any bytes it retains (out-of-order
                // fragments) into owned allocations here, while the packet
                // buffer is still alive. In-order contiguous bytes are
                // consumed straight through and never copied.
                let report = stream.ingest(frame.offset, &frame.data, frame.fin)?;
                let end = frame
                    .offset
                    .checked_add(frame.data.len() as u64)
                    .ok_or(ProtocolError::InvalidRange {
                        start: frame.offset,
                        end: 0,
                    })?;
                // Check against the working credit, charging the running
                // counter so later frames in this datagram see the
                // cumulative unique-byte total.
                credit.check_authorization(stream_id, end, report.unique_bytes)?;
                credit.commit_authorization(stream_id, end, report.unique_bytes);
                unique_total += report.unique_bytes;
                duplicate_total += report.duplicate_bytes;
                pending_events.push(ConnectionEvent::StreamReadable {
                    stream_id,
                    contiguous_end: report.contiguous_end,
                });
                if let Some(final_size) = report.final_size {
                    if report.contiguous_end >= final_size {
                        pending_events.push(ConnectionEvent::StreamFinished {
                            stream_id,
                            final_size,
                        });
                    }
                }
            }
            BorrowedFrame::MaxData { maximum } => {
                staged_frames.push(StagedFrame::MaxData { maximum: *maximum });
            }
            BorrowedFrame::MaxStreamData { stream_id, maximum } => {
                staged_frames.push(StagedFrame::MaxStreamData {
                    stream_id: *stream_id,
                    maximum: *maximum,
                });
            }
            BorrowedFrame::ResetStream {
                stream_id,
                code,
                final_size,
            } => {
                let stream = ensure_staged_recv(
                    &mut stream_staging,
                    recv_streams,
                    *stream_id,
                    config.maximum_stream_ranges,
                    config.maximum_hole_bytes,
                );
                let remaining = stream.reset(*code, *final_size)?;
                if remaining > 0 {
                    credit.check_authorization(*stream_id, *final_size, remaining)?;
                    credit.commit_authorization(*stream_id, *final_size, remaining);
                }
                pending_events.push(ConnectionEvent::StreamReset {
                    stream_id: *stream_id,
                    code: *code,
                    final_size: *final_size,
                });
            }
            BorrowedFrame::StopSending { stream_id, code } => {
                // Validate the transition without mutating the send stream;
                // the reset is replayed identically at commit.
                match send_streams.get(stream_id) {
                    Some(stream) => stream.check_reset()?,
                    // A STOP_SENDING for an unknown stream creates it at
                    // commit, mirroring ensure_send_stream.
                    None => SendStream::new(*stream_id).check_reset()?,
                };
                staged_frames.push(StagedFrame::StopSending {
                    stream_id: *stream_id,
                    code: *code,
                });
            }
            BorrowedFrame::ConnectionClose { code, reason } => {
                // Force the borrowed reason into an owned string while the
                // packet buffer is still borrowed, so the committed state
                // never references the reusable buffer.
                let reason = reason.to_string();
                staged_frames.push(StagedFrame::ConnectionClose {
                    code: *code,
                    reason,
                });
            }
        }
    }

    // All frames validated. Package the working state for commit. The
    // staged RecvStreams already own every retained byte, so dropping the
    // packet borrow after commit is safe.
    Ok(vec![StagedFrame::Batch {
        stream_staging,
        credit,
        events: pending_events,
        unique_bytes: unique_total,
        duplicate_bytes: duplicate_total,
    }]
    .into_iter()
    .chain(staged_frames)
    .collect())
}

fn control_key(frame: &Frame) -> String {
    match frame {
        Frame::Ping => "ping".into(),
        Frame::Ack(_) => "ack".into(),
        Frame::OpenStream { stream_id } => format!("open:{stream_id}"),
        Frame::MaxData { maximum } => format!("max-data:{maximum}"),
        Frame::MaxStreamData { stream_id, maximum } => {
            format!("max-stream:{stream_id}:{maximum}")
        }
        Frame::ResetStream {
            stream_id,
            code,
            final_size,
        } => format!("reset:{stream_id}:{code}:{final_size}"),
        Frame::StopSending { stream_id, code } => format!("stop:{stream_id}:{code}"),
        Frame::ConnectionClose { code, reason } => format!("close:{code}:{reason}"),
        Frame::Stream(_) => "stream".into(),
    }
}

fn parse_control_key(key: &str) -> Option<Frame> {
    let mut parts = key.split(':');
    match parts.next()? {
        "ping" => Some(Frame::Ping),
        "open" => Some(Frame::OpenStream {
            stream_id: parts.next()?.parse().ok()?,
        }),
        "max-data" => Some(Frame::MaxData {
            maximum: parts.next()?.parse().ok()?,
        }),
        "max-stream" => Some(Frame::MaxStreamData {
            stream_id: parts.next()?.parse().ok()?,
            maximum: parts.next()?.parse().ok()?,
        }),
        "reset" => Some(Frame::ResetStream {
            stream_id: parts.next()?.parse().ok()?,
            code: parts.next()?.parse().ok()?,
            final_size: parts.next()?.parse().ok()?,
        }),
        "stop" => Some(Frame::StopSending {
            stream_id: parts.next()?.parse().ok()?,
            code: parts.next()?.parse().ok()?,
        }),
        "close" => Some(Frame::ConnectionClose {
            code: parts.next()?.parse().ok()?,
            reason: parts.collect::<Vec<_>>().join(":"),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::StreamFrame;

    fn pump(left: &mut Connection, right: &mut Connection, mut now: u64) {
        for _ in 0..100 {
            let mut progressed = false;
            if let Some(packet) = left.poll_transmit(now).unwrap() {
                right.receive_datagram(&packet, now + 10).unwrap();
                progressed = true;
            }
            if let Some(packet) = right.poll_transmit(now + 20).unwrap() {
                left.receive_datagram(&packet, now + 30).unwrap();
                progressed = true;
            }
            now += 100;
            if !progressed {
                break;
            }
        }
    }

    #[test]
    fn two_streams_deliver_independent_bytes() {
        let config = SessionConfig::default();
        let mut left = Connection::new(99, config.clone());
        let mut right = Connection::new(99, config);
        let first = left.open_stream().unwrap();
        let second = left.open_stream().unwrap();
        left.write_stream(first, b"alpha").unwrap();
        left.finish_stream(first).unwrap();
        left.write_stream(second, b"beta").unwrap();
        left.finish_stream(second).unwrap();
        pump(&mut left, &mut right, 0);
        assert_eq!(right.read_stream(first, 100).unwrap().data, b"alpha");
        assert_eq!(right.read_stream(second, 100).unwrap().data, b"beta");
    }

    #[test]
    fn reset_one_stream_keeps_connection_and_other_stream_alive() {
        let config = SessionConfig::default();
        let mut left = Connection::new(100, config.clone());
        let mut right = Connection::new(100, config);
        let reset = left.open_stream().unwrap();
        let live = left.open_stream().unwrap();
        left.write_stream(reset, b"discard").unwrap();
        left.reset_stream(reset, 7).unwrap();
        left.write_stream(live, b"survives").unwrap();
        left.finish_stream(live).unwrap();
        pump(&mut left, &mut right, 0);
        assert!(matches!(
            right.read_stream(reset, 100),
            Err(ProtocolError::StreamReset { code: 7, .. })
        ));
        assert_eq!(right.read_stream(live, 100).unwrap().data, b"survives");
        assert_eq!(right.state(), &ConnectionState::Active);
    }

    fn encode_datagram(packet_number: u64, frames: Vec<Frame>) -> Vec<u8> {
        Packet::new(7, packet_number, frames).encode().unwrap()
    }

    #[test]
    fn failed_frame_rolls_back_every_earlier_frame_in_the_datagram() {
        // The first frame would normally deliver stream 0 bytes; the second
        // blows the stream receive window. A transactional receive must
        // reject the whole datagram and expose none of the first frame.
        let mut config = SessionConfig::default();
        config.stream_receive_window = 4;
        let mut receiver = Connection::new(7, config);
        let datagram = encode_datagram(
            0,
            vec![
                Frame::Stream(StreamFrame {
                    stream_id: 0,
                    offset: 0,
                    fin: false,
                    data: b"ab".to_vec(),
                }),
                // Adjacent (no overlap) but reaches offset 7 past the window.
                Frame::Stream(StreamFrame {
                    stream_id: 0,
                    offset: 2,
                    fin: false,
                    data: b"12345".to_vec(),
                }),
            ],
        );
        let error = receiver.receive_datagram(&datagram, 0).unwrap_err();
        assert!(matches!(
            error,
            ProtocolError::FlowControl {
                scope: "stream receive",
                ..
            }
        ));
        // No hidden fragment from the first frame may survive the rollback.
        let read = receiver.read_stream(0, 100).unwrap();
        assert!(read.data.is_empty());
        assert!(!receiver.stream_ids().contains(&0));
        // The connection stays usable and a later valid datagram works.
        let good = encode_datagram(
            1,
            vec![Frame::Stream(StreamFrame {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"ab".to_vec(),
            })],
        );
        receiver.receive_datagram(&good, 1).unwrap();
        assert_eq!(receiver.read_stream(0, 100).unwrap().data, b"ab");
    }

    #[test]
    fn conflicting_frame_rolls_back_earlier_frame_in_same_datagram() {
        let config = SessionConfig::default();
        let mut receiver = Connection::new(7, config);
        let datagram = encode_datagram(
            0,
            vec![
                Frame::Stream(StreamFrame {
                    stream_id: 0,
                    offset: 0,
                    fin: false,
                    data: b"abcd".to_vec(),
                }),
                // Conflicting bytes over the same offset range.
                Frame::Stream(StreamFrame {
                    stream_id: 0,
                    offset: 2,
                    fin: false,
                    data: b"XY".to_vec(),
                }),
            ],
        );
        assert!(matches!(
            receiver.receive_datagram(&datagram, 0),
            Err(ProtocolError::ConflictingData { .. })
        ));
        let read = receiver.read_stream(0, 100).unwrap();
        assert!(read.data.is_empty());
        assert!(!receiver.stream_ids().contains(&0));
    }

    #[test]
    fn out_of_order_bytes_stay_readable_after_buffer_is_reused() {
        // A retained out-of-order fragment must own its bytes, because the
        // receive buffer is overwritten by the next datagram.
        let config = SessionConfig::default();
        let mut receiver = Connection::new(7, config);
        let tail = encode_datagram(
            0,
            vec![Frame::Stream(StreamFrame {
                stream_id: 0,
                offset: 3,
                fin: true,
                data: b"def".to_vec(),
            })],
        );
        receiver.receive_datagram(&tail, 0).unwrap();
        // Reuse the same connection buffer with the next (distinct packet
        // number) datagram.
        let head = encode_datagram(
            1,
            vec![Frame::Stream(StreamFrame {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"abc".to_vec(),
            })],
        );
        receiver.receive_datagram(&head, 1).unwrap();
        assert_eq!(receiver.read_stream(0, 100).unwrap().data, b"abcdef");
    }

    #[test]
    fn close_frame_after_failed_frame_is_not_committed() {
        let mut config = SessionConfig::default();
        config.stream_receive_window = 4;
        let mut receiver = Connection::new(7, config);
        let datagram = encode_datagram(
            0,
            vec![
                Frame::Stream(StreamFrame {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: b"12345".to_vec(),
            }),
            Frame::ConnectionClose {
                code: 99,
                reason: "should not land".into(),
            },
        ]);
        assert!(matches!(
            receiver.receive_datagram(&datagram, 0),
            Err(ProtocolError::FlowControl { .. })
        ));
        // The close must not have been applied either.
        assert_eq!(receiver.state(), &ConnectionState::Active);
    }

    #[test]
    fn ack_before_a_failed_frame_is_rolled_back_with_the_datagram() {
        let mut config = SessionConfig::default();
        config.stream_receive_window = 4;
        let mut receiver = Connection::new(7, config);
        // An ACK frame first (its ranges are structurally valid), then a
        // stream frame that violates the receive window.
        let datagram = encode_datagram(
            0,
            vec![
                Frame::Ack(crate::codec::AckFrame {
                    delay_micros: 0,
                    ranges: vec![0..1],
                }),
                Frame::Stream(StreamFrame {
                    stream_id: 0,
                    offset: 0,
                    fin: false,
                    data: b"12345".to_vec(),
                }),
            ],
        );
        assert!(matches!(
            receiver.receive_datagram(&datagram, 0),
            Err(ProtocolError::FlowControl { .. })
        ));
        // No events from the rolled-back ACK (or stream) frame survive.
        assert!(receiver.drain_events().is_empty());
        assert!(!receiver.stream_ids().contains(&0));
        assert_eq!(receiver.state(), &ConnectionState::Active);
    }
}
