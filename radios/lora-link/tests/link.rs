//! The link must deliver every byte, in order, exactly once, over a radio that drops, duplicates and reorders
//! nothing beyond what a half-duplex LoRa link can (loss and duplicate ACKs), within a retry budget.
use lora_link::{Link, LinkConfig, LinkError, Radio};
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Two radios sharing an air: frames sent by one appear at the other, each lost with probability `loss`.
#[derive(Clone)]
struct Air {
    to_a: Arc<Mutex<VecDeque<Vec<u8>>>>,
    to_b: Arc<Mutex<VecDeque<Vec<u8>>>>,
}
struct SimRadio {
    tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
    rx: Arc<Mutex<VecDeque<Vec<u8>>>>,
    rng: StdRng,
    loss: f64,
    sent: usize,
    drop_second: bool,
}
impl Radio for SimRadio {
    fn max_frame(&self) -> usize { 200 }
    fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
        assert!(frame.len() <= self.max_frame());
        self.sent += 1;
        if !(self.drop_second && frame[1] == 1) && !self.rng.gen_bool(self.loss) {
            self.tx.lock().unwrap().push_back(frame.to_vec());
        }
        Ok(())
    }
    fn recv(&mut self, timeout: Duration) -> std::io::Result<Option<Vec<u8>>> {
        let end = std::time::Instant::now() + timeout;
        loop {
            if let Some(f) = self.rx.lock().unwrap().pop_front() {
                return Ok(Some(f));
            }
            if std::time::Instant::now() >= end {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}
fn pair(loss: f64, seed: u64) -> (SimRadio, SimRadio) {
    let air = Air { to_a: Default::default(), to_b: Default::default() };
    let a = SimRadio { tx: air.to_b.clone(), rx: air.to_a.clone(), rng: StdRng::seed_from_u64(seed), loss, drop_second: false, sent: 0 };
    let b = SimRadio { tx: air.to_a.clone(), rx: air.to_b.clone(), rng: StdRng::seed_from_u64(seed + 1), loss, drop_second: false, sent: 0 };
    (a, b)
}
fn cfg() -> LinkConfig {
    LinkConfig { ack_timeout: Duration::from_millis(20), max_retries: 30 }
}

fn exchange(loss: f64, seed: u64, msgs: &[usize]) {
    let (a, b) = pair(loss, seed);
    let msgs: Vec<Vec<u8>> = msgs.iter().enumerate().map(|(i, n)| (0..*n).map(|j| (i * 31 + j) as u8).collect()).collect();
    let expect = msgs.clone();
    let rx = std::thread::spawn(move || {
        let mut l = Link::new(b, cfg());
        let got = expect.iter().map(|_| l.recv_message(Duration::from_secs(10)).unwrap()).collect::<Vec<_>>();
        // Stay to re-acknowledge a final fragment whose ACK was lost (the firmware does this after each login).
        l.linger(Duration::from_millis(1500)).unwrap();
        got
    });
    let mut l = Link::new(a, cfg());
    for m in &msgs {
        l.send_message(m).unwrap();
    }
    // Keep answering retransmissions until the receiver has everything.
    let got = rx.join().unwrap();
    assert_eq!(got, msgs);
}

#[test]
fn lossless_exchange_of_login_sized_messages() {
    exchange(0.0, 1, &[37, 195, 151, 9, 540, 1]);
}

#[test]
fn twenty_percent_loss_still_delivers_in_order() {
    exchange(0.2, 7, &[37, 195, 540, 9]);
}

#[test]
fn heavy_loss_gives_up_with_an_error() {
    let (a, _b) = pair(1.0, 3);
    let mut l = Link::new(a, LinkConfig { ack_timeout: Duration::from_millis(5), max_retries: 4 });
    assert!(matches!(l.send_message(&[1, 2, 3]), Err(LinkError::NoAck)));
}

#[test]
fn fragments_fit_the_radio_frame() {
    // A 540-byte message_3 needs ceil(540 / (200 - header)) fragments; each frame must fit (asserted in SimRadio).
    exchange(0.0, 9, &[540, 540]);
}

#[test]
fn empty_message_round_trips() {
    exchange(0.0, 11, &[0, 5]);
}

#[test]
fn many_seeds_at_thirty_percent_loss() {
    for seed in 100..112 {
        exchange(0.3, seed, &[37, 195, 151, 9]);
    }
}

#[test]
fn edhoc_style_ping_pong_under_loss() {
    for seed in 200..210 {
        let (a, b) = pair(0.25, seed);
        let gw = std::thread::spawn(move || {
            let mut l = Link::new(b, cfg());
            let m1 = l.recv_message(Duration::from_secs(10)).unwrap();
            assert_eq!(m1.len(), 37);
            l.send_message(&vec![2u8; 195]).unwrap();
            let m3 = l.recv_message(Duration::from_secs(10)).unwrap();
            assert_eq!(m3.len(), 151);
            l.send_message(&[4u8; 9]).unwrap(); // a lost final ACK is covered by the device lingering
        });
        let mut l = Link::new(a, cfg());
        l.send_message(&[1u8; 37]).unwrap();
        assert_eq!(l.recv_message(Duration::from_secs(10)).unwrap().len(), 195);
        l.send_message(&[3u8; 151]).unwrap();
        assert_eq!(l.recv_message(Duration::from_secs(10)).unwrap(), vec![4u8; 9]);
        l.linger(Duration::from_millis(1500)).unwrap();
        gw.join().unwrap();
    }
}

#[test]
fn independent_reboot_next_open_succeeds() {
    let (a, b) = pair(0.0, 17);
    let gateway = std::thread::spawn(move || {
        let mut link = Link::new(b, cfg());
        for _ in 0..2 {
            assert_eq!(link.recv_message(Duration::from_secs(2)).unwrap(), [1]);
            link.send_message(&[1]).unwrap();
            assert_eq!(link.recv_message(Duration::from_secs(2)).unwrap(), [3]);
        }
    });
    for _ in 0..2 {
        let radio = SimRadio {
            tx: a.tx.clone(), rx: a.rx.clone(), rng: a.rng.clone(),
            loss: 0.0, sent: 0, drop_second: false,
        };
        let mut device = Link::new(radio, cfg());
        device.send_message(&[1]).unwrap();
        assert_eq!(device.recv_message(Duration::from_secs(2)).unwrap(), [1]);
        device.send_message(&[3]).unwrap();
    }
    gateway.join().unwrap();
}

#[test]
fn no_ack_discards_partial_before_close() {
    let (mut a, b) = pair(0.0, 18);
    a.drop_second = true;
    let gateway = std::thread::spawn(move || {
        let mut link = Link::new(b, cfg());
        assert_eq!(link.recv_message(Duration::from_secs(3)).unwrap(), [3]);
        assert_eq!(link.recv_message(Duration::from_secs(3)).unwrap(), [1]);
    });
    let mut device = Link::new(a, cfg());
    assert!(matches!(device.send_message(&[2; 300]), Err(LinkError::NoAck)));
    device.send_message(&[3]).unwrap();
    device.send_message(&[1]).unwrap();
    gateway.join().unwrap();
}
