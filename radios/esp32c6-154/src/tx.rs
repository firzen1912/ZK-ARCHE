use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;

// One task submits frames. The ISR only touches the two atomics.
// Odd = pending, even = completed. Keep the allocation until completion,
// even if the submitting task times out or drops its radio.
pub struct Slot {
    buffer: Mutex<Vec<u8>>,
    address: AtomicUsize,
    state: AtomicU32,
}

impl Slot {
    pub const fn new() -> Self {
        Self {
            buffer: Mutex::new(Vec::new()),
            address: AtomicUsize::new(0),
            state: AtomicU32::new(0),
        }
    }

    fn available(&self) -> bool {
        self.state.load(Ordering::Acquire) & 1 == 0
    }

    pub fn submit(&self, frame: Vec<u8>, generation: u32) -> Option<*const u8> {
        if !self.available() {
            return None;
        }
        let ptr = frame.as_ptr();
        *self.buffer.lock().unwrap() = frame;
        self.address.store(ptr as usize, Ordering::Relaxed);
        self.state.store(generation | 1, Ordering::Release);
        Some(ptr)
    }

    #[inline(always)]
    pub fn finish(&self, frame: *const u8) {
        let pending = self.state.load(Ordering::Acquire);
        if pending & 1 != 0 && self.address.load(Ordering::Relaxed) == frame as usize {
            let _ = self.state.compare_exchange(
                pending, pending & !1, Ordering::Release, Ordering::Relaxed,
            );
        }
    }

    pub fn completed(&self, generation: u32) -> bool {
        self.state.load(Ordering::Acquire) == generation
    }
}

#[test]
fn late_callback_only_releases_timed_out_generation() {
    let slot = Slot::new();
    let a = slot.submit(vec![1], 2).unwrap();
    assert!(slot.submit(vec![2], 4).is_none());
    assert!(!slot.completed(2));
    slot.finish(a);
    assert!(slot.completed(2));
    let b = slot.submit(vec![2], 4).unwrap();
    slot.finish(a);
    assert!(!slot.completed(4));
    slot.finish(b);
    assert!(slot.completed(4));
}
