//! In-memory, independently seeded radio directions with delayed delivery.
use lora_link::Radio;
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::{
    io,
    sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub struct Profile {
    pub name: &'static str,
    pub max_frame: usize,
    pub one_way_delay: Duration,
    pub loss: f64,
}
pub fn ble() -> Profile {
    Profile {
        name: "ble",
        max_frame: 244,
        one_way_delay: Duration::from_millis(4),
        loss: 0.01,
    }
}
pub fn lora() -> Profile {
    Profile {
        name: "lora",
        max_frame: 200,
        one_way_delay: Duration::from_millis(330),
        loss: 0.10,
    }
}
pub fn ieee802154() -> Profile {
    Profile {
        name: "ieee802154",
        max_frame: 100,
        one_way_delay: Duration::from_millis(4),
        loss: 0.03,
    }
}

type Frame = (Instant, Vec<u8>);
#[derive(Default, Debug, Clone, Copy)]
pub struct AirStats {
    pub bytes: u64,
    pub resends: u64,
}

pub struct SimRadio {
    air: Arc<Mutex<AirStats>>,
    last_data: Vec<u8>,
    profile: Profile,
    rng: StdRng,
    tx: Sender<Frame>,
    rx: Receiver<Frame>,
    pending: Option<Frame>,
}

pub fn pair(profile: Profile, seed: u64) -> (SimRadio, SimRadio) {
    assert!(profile.max_frame > 3 && (0.0..=1.0).contains(&profile.loss));
    let (a_tx, a_rx) = channel();
    let (b_tx, b_rx) = channel();
    let mut seeds = StdRng::seed_from_u64(seed);
    let air = Arc::new(Mutex::new(AirStats::default()));
    let mut endpoint = |tx, rx| SimRadio {
        profile,
        rng: StdRng::from_rng(&mut seeds).unwrap(),
        tx,
        rx,
        pending: None,
        air: air.clone(),
        last_data: Vec::new(),
    };
    (endpoint(a_tx, b_rx), endpoint(b_tx, a_rx))
}

impl SimRadio {
    /// Both directions since the previous snapshot, including dropped frames.
    pub fn take_air_stats(&self) -> AirStats {
        std::mem::take(&mut *self.air.lock().unwrap())
    }
}

impl Radio for SimRadio {
    fn max_frame(&self) -> usize {
        self.profile.max_frame
    }
    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.len() > self.max_frame() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversized radio frame",
            ));
        }
        {
            let mut air = self.air.lock().unwrap();
            air.bytes += frame.len() as u64;
            // Stop-and-wait repeats the same DATA fragment (including ID and
            // sequence). ACKs count toward bytes but are never retried on a timer.
            if frame.first() == Some(&1) {
                if self.last_data == frame {
                    air.resends += 1;
                }
                self.last_data.clear();
                self.last_data.extend_from_slice(frame);
            }
        }
        if !self.rng.gen_bool(self.profile.loss) {
            self.tx
                .send((Instant::now() + self.profile.one_way_delay, frame.to_vec()))
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(())
    }
    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        if self.pending.is_none() {
            self.pending = match self.rx.recv_timeout(timeout) {
                Ok(frame) => Some(frame),
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
            };
        }
        // Keep an in-flight frame across short polls, without blocking the sender.
        let due = self.pending.as_ref().unwrap().0;
        thread::sleep(due.min(deadline).saturating_duration_since(Instant::now()));
        if due > deadline {
            return Ok(None);
        }
        Ok(self.pending.take().map(|(_, bytes)| bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_both_directions_even_on_loss() {
        let (mut a, mut b) = pair(Profile { loss: 1.0, ..ble() }, 1);
        let data = [1, 0, 3, 4, 0, 0, 0, 42];
        let ack = [2, 0, 0, 4, 0, 0, 0];
        a.send(&data).unwrap();
        b.send(&ack).unwrap();
        a.send(&data).unwrap();
        b.send(&ack).unwrap();
        let stats = a.take_air_stats();
        assert_eq!(stats.bytes, 30);
        assert_eq!(stats.resends, 1);
        assert_eq!(b.take_air_stats().bytes, 0);
    }
}
