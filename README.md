# StreamBraid

StreamBraid is a dependency-free Rust transport for applications that own both ends of a loopback UDP link. One connection carries independent ordered byte streams, acknowledges packet-number ranges, retransmits only missing stream intervals, enforces connection and stream credit separately, and lets either stream direction finish or reset without closing the connection.

The code is split by production responsibility:

- `codec` owns the versioned packet and frame representation;
- `ranges` owns canonical interval sets and packet acknowledgement history;
- `flow` owns transactional send reservations and unique-byte receive credit;
- `loss` owns RTT, packet loss, probe deadlines and sent-frame evidence;
- `stream` owns ordered send/receive bytes and independent direction states;
- `session` composes those contracts, provides real UDP drivers and writes binary captures.

## Build and test

Rust 1.85 or newer is sufficient. The project has no crates.io dependencies.

```bash
cargo test --all-targets
cargo build --release
```

## Real UDP demonstration

Start the server in one process, then the client in another:

```bash
cargo run --bin streambraid-scenario -- server --bind 127.0.0.1:47037 --streams 2 --capture server.bin
cargo run --bin streambraid-scenario -- client --server 127.0.0.1:47037 --data alpha --data beta --capture client.bin
cargo run --bin streambraid-capture -- client.bin
```

The client accepts `--drop 1,3` to discard selected outbound packet numbers. The loss timer later retransmits the missing stream intervals without spending new flow-control credit. Captures retain the exact v1/v2 datagrams and direction (`Sent`, `Received`, or `Dropped`).

## Compatibility and failure controls

`fixtures/v1-stream-packet.hex` stores the exact bytes of a real legacy packet generated through the production v1 encoder; the compatibility test decodes those bytes with the normal packet decoder. Version two length-prefixes every frame so unknown or malformed boundaries cannot consume the following control frame. The test suite also exposes deterministic loss, duplicate overlap, conflicting overlap, flow-limit, half-close, reset and connection-close paths.

### Borrowed packet buffer and transactional receive

The receive hot path decodes a datagram into a reusable `PacketBuffer` held by each connection. Parsing produces a `BorrowedPacket` whose stream payloads and close reasons borrow the buffer instead of being copied into a fresh `Vec` per frame; the only parse-time allocations are the frame metadata whose count is declared on the wire (for example ACK ranges). A counting-allocator test pins this: decoding a packet with many tiny stream frames makes exactly one allocation regardless of the frame count, and successive receives reuse the buffer storage.

Bytes that must outlive the buffer — the out-of-order fragments a `RecvStream` retains — are promoted into owned storage while the buffer is still borrowed; contiguous in-order bytes pass through without a copy. A whole datagram is validated in two phases. The staging phase works on cloned per-stream state and a working credit ledger and never mutates the connection, so an illegal length or a failure on frame N discards the effects of frames 0..N as well (no hidden stream fragment, no charged credit, no recorded packet observation or connection close). Only after every frame validates are the staged effects committed together. The frame-count (`MAX_FRAMES_PER_PACKET`) and datagram-size (`MAX_DATAGRAM_SIZE`) guards and every protocol close code are shared by the v1 and v2 paths, so legacy and current captures surface identical results and error codes.


The transport is intentionally scoped to a private loopback product. It is not a secure Internet protocol: it has no cryptographic authentication, congestion controller, path MTU discovery or NAT traversal.

