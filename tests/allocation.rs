//! Pins the receive-side allocation contract with a process-global counting
//! allocator. Because the allocator counter is shared, every measurement
//! lives in a single test with a single reset/load window; running the
//! assertions back-to-back keeps background allocations out of the window.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use streambraid::codec::{decode_borrowed, Frame, Packet, PacketBuffer, StreamFrame};

struct CountingAlloc;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

fn many_small_frame_packet(frame_count: usize) -> Vec<u8> {
    let frames: Vec<Frame> = (0..frame_count)
        .map(|i| Frame::Stream(StreamFrame {
            stream_id: (i % 4) as u64,
            offset: i as u64,
            fin: false,
            data: vec![0xabu8; 4],
        }))
        .collect();
    Packet::new(7, 0, frames).encode().unwrap()
}

#[test]
fn receive_parsing_allocates_per_packet_not_per_frame() {
    let few = many_small_frame_packet(4);
    let many = many_small_frame_packet(32);

    // Warm up so one-time lazy allocations stay out of the measurement.
    drop(decode_borrowed(&few).unwrap());
    drop(decode_borrowed(&many).unwrap());

    // --- Borrowed decode: one window per decode, read immediately. ---
    ALLOCATIONS.store(0, Ordering::SeqCst);
    let packet = decode_borrowed(&many).unwrap();
    let many_frame_allocs = ALLOCATIONS.load(Ordering::SeqCst);
    assert_eq!(packet.frames.len(), 32);
    drop(packet);

    ALLOCATIONS.store(0, Ordering::SeqCst);
    let packet = decode_borrowed(&few).unwrap();
    let few_frame_allocs = ALLOCATIONS.load(Ordering::SeqCst);
    assert_eq!(packet.frames.len(), 4);
    drop(packet);

    // No ACK frames here, so the only parse allocation is the frames Vec.
    // Eight times as many stream frames must not mean more allocations.
    assert_eq!(
        many_frame_allocs, 1,
        "parsing 32 stream frames made {many_frame_allocs} allocations"
    );
    assert_eq!(few_frame_allocs, 1);

    // --- Reusable buffer: storage is grown once then never again. ---
    let first = many_small_frame_packet(8);
    let second = many_small_frame_packet(16);
    let mut buffer = PacketBuffer::new();
    // Prime with the largest packet so steady state needs no growth.
    drop(buffer.decode(&second).unwrap());
    drop(buffer.decode(&first).unwrap());

    ALLOCATIONS.store(0, Ordering::SeqCst);
    let packet = buffer.decode(&first).unwrap();
    let first_allocs = ALLOCATIONS.load(Ordering::SeqCst);
    assert_eq!(packet.frames.len(), 8);
    drop(packet);

    let packet = buffer.decode(&second).unwrap();
    let total_allocs = ALLOCATIONS.load(Ordering::SeqCst);
    assert_eq!(packet.frames.len(), 16);
    drop(packet);

    // Two decodes each pay only for the frames Vec; the datagram storage
    // itself contributes zero allocations because the buffer is reused.
    assert_eq!(first_allocs, 1);
    assert_eq!(total_allocs, 2);
}
