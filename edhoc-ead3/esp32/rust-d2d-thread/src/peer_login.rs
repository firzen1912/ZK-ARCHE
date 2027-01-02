//! TASK C copy of radio154-common/login.rs: the login is `run_peer_initiator` (the responder peer proves its
//! role in EAD_4, verified against the peer record); extra CSV columns ead4, peer_verify_us.
//! Original header: Device-side login loop shared by the Thread and Zigbee firmwares (esp32/rust-login-thread,
//! esp32/rust-login-zigbee). Same login code as esp32/rust-login (`zk_ead3::flow::run_initiator`); only the
//! transport differs. Every EDHOC message goes as one packet [0xA0|msg_index, login_seq] + message, or as
//! fragments [0xB0|msg_index, login_seq, k<<4|n] + chunk if longer than the radio's packet (frag.rs). No
//! retransmission at this layer (the MAC acknowledges and retries each frame); a lost packet fails the login
//! after RX_TIMEOUT.
//!
//! CSV: the rust-login columns. connect_us is empty (there is no connection); rssi_dbm = RSSI of the last
//! packet received in the login (message_4 on success). Per-login radio details: '# <transport> run=' lines.
use curve25519_dalek::scalar::Scalar;
use std::io;
use std::time::{Duration, Instant};
use zk_ead3::flow::{run_peer_initiator, Channel, InitiatorConfig, PeerCheck, RoleClaim, VersionStore, DEFAULT_K_MIN};
use zk_ead3::owner::OwnerPublic;
use zk_ead3::role_proof::{self, RoleSecret};

use crate::frag;

pub const RX_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Rx {
    pub data: Vec<u8>,
    pub rssi: i8,
    pub lqi: u8,
}

pub trait Radio {
    /// Largest packet this radio carries in one datagram/ASDU (incl. the 2-3 byte header).
    fn max_packet(&self) -> usize;
    /// Sends one packet; returns the send time in us (as the radio API reports it).
    fn send(&mut self, p: &[u8]) -> io::Result<u64>;
    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Rx>>;
    /// Radio counters as "name=value ..." (cumulative); printed per login.
    fn counters(&mut self) -> Vec<(&'static str, u32)>;
}

#[derive(Default)]
struct Stats {
    tx_us: Vec<u64>,
    tx_frags: Vec<u32>,
    rx: Vec<(i8, u8)>,
    rx_frags: Vec<u32>,
    ignored: u32,
}

struct Ch<'a, R: Radio> {
    radio: &'a mut R,
    seq: u8,
    next_tx: u8,
    next_rx: u8,
    stats: Stats,
}

impl<R: Radio> Channel for Ch<'_, R> {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let pkts = frag::packets(self.next_tx, self.seq, msg, self.radio.max_packet())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut us = 0;
        for p in &pkts {
            us += self.radio.send(p)?;
        }
        self.stats.tx_us.push(us);
        self.stats.tx_frags.push(pkts.len() as u32);
        self.next_tx += 2;
        Ok(())
    }

    fn recv(&mut self) -> io::Result<Vec<u8>> {
        let t = Instant::now();
        let mut re = frag::Reassembly::new(self.next_rx, self.seq);
        loop {
            let left = RX_TIMEOUT.checked_sub(t.elapsed()).unwrap_or_default();
            let Some(p) = self.radio.recv(left)? else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("rx timeout waiting for message_{} ({} fragments received)", self.next_rx, re.fragments),
                ));
            };
            match re.accept(&p.data) {
                frag::Accept::Done(msg) => {
                    self.stats.rx.push((p.rssi, p.lqi));
                    self.stats.rx_frags.push(re.fragments);
                    self.next_rx += 2;
                    return Ok(msg);
                }
                frag::Accept::Partial => {}
                frag::Accept::Foreign => self.stats.ignored += 1,
            }
        }
    }
}

pub struct Campaign {
    pub transport: &'static str,
    pub runs: usize,
    pub warmup: usize,
    pub cred_i: &'static [u8],
    pub i_key: [u8; 32],
    pub cred_r: &'static [u8],
    pub dev_secret: Option<&'static [u8; 40]>,
    pub owner_pub: Option<&'static [u8; 32]>,
    pub peer_record: &'static [u8],
}

fn join<T: ToString>(v: &[T]) -> String {
    v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(";")
}

pub fn run<R: Radio>(radio: &mut R, c: &Campaign) -> usize {
    let mode = "edhoc+policy+role+peer";
    let role = c.dev_secret.map(|data| {
        let role = u64::from_be_bytes(data[..8].try_into().unwrap());
        let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(data[8..].try_into().unwrap()))
            .expect("secret blind not canonical");
        RoleClaim {
            secret: RoleSecret { role, blind },
            commitment: role_proof::commit(role, &blind),
            owner: OwnerPublic::from_bytes(c.owner_pub.expect("owner.pub")).expect("owner public key"),
            k_min: DEFAULT_K_MIN,
        }
    });
    let cfg = InitiatorConfig { i: c.i_key, cred_i: c.cred_i.to_vec(), cred_r: Some(c.cred_r.to_vec()), role };
    let mut versions = VersionStore::default();
    let peer = PeerCheck::new(&OwnerPublic::from_bytes(c.owner_pub.expect("owner.pub")).expect("owner"), c.peer_record)
        .expect("peer record signature");
    println!("# d2d peer_record_bytes={} (owner signature verified at boot) mode=edhoc+policy+role+peer (EAD_4 label 24)", c.peer_record.len());
    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us,e2e_us,rssi_dbm,ead4,peer_verify_us");
    let mut failures = 0usize;
    for run in 0..(c.warmup + c.runs) {
        let measured = run >= c.warmup;
        let r = run.wrapping_sub(c.warmup);
        let before = radio.counters();
        let t = Instant::now();
        let mut ch = Ch { radio: &mut *radio, seq: run as u8, next_tx: 1, next_rx: 2, stats: Stats::default() };
        let res = run_peer_initiator(&mut ch, &cfg, &mut versions, &peer);
        let e2e_us = t.elapsed().as_micros();
        let st = ch.stats;
        let after = radio.counters();
        let deltas = before
            .iter()
            .zip(after.iter())
            .map(|((n, a), (_, b))| format!("{n}={}", b.wrapping_sub(*a)))
            .collect::<Vec<_>>()
            .join(" ");
        // 127 = the radio API reports no RSSI (Zigbee APS indications carry LQI only): column left empty.
        let rssi = st.rx.last().filter(|x| x.0 != 127).map(|x| x.0.to_string()).unwrap_or_default();
        let line = format!(
            "# {} run={run} measured={} tx_us={} tx_frags={} rx_frags={} rx_rssi_dbm={} rx_lqi={} ignored_packets={} {deltas}",
            c.transport,
            measured as u8,
            join(&st.tx_us),
            join(&st.tx_frags),
            join(&st.rx_frags),
            join(&st.rx.iter().map(|x| x.0).collect::<Vec<_>>()),
            join(&st.rx.iter().map(|x| x.1).collect::<Vec<_>>()),
            st.ignored
        );
        match res {
            Ok(rep) if measured => println!(
                "client,{r},{mode},{},1,,{},{},{},{},{},{},{},{},{},,{e2e_us},{rssi},{},{}",
                rep.n_roles,
                rep.msg_len[0],
                rep.msg_len[1],
                rep.msg_len[2],
                rep.msg_len[3],
                rep.ead2_len,
                rep.ead3_len,
                rep.policy_check.as_micros(),
                rep.prove.as_micros(),
                rep.total.as_micros(),
                rep.ead4_len,
                rep.peer_verify.as_micros(),
            ),
            Ok(_) => {}
            Err(e) => {
                failures += 1;
                if measured {
                    println!("client,{r},{mode},,0,\"{e}\",,,,,,,,,,,{e2e_us},{rssi},,");
                }
            }
        }
        println!("{line}");
        // Drain anything late (e.g. a duplicate) before the next login.
        while let Ok(Some(_)) = radio.recv(Duration::from_millis(1)) {}
    }
    failures
}

pub fn mem_report(tag: &str) {
    use esp_idf_svc::sys;
    let min_free = unsafe { sys::esp_get_minimum_free_heap_size() };
    let free = unsafe { sys::esp_get_free_heap_size() };
    let stack_unused = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    println!(
        "# mem_{tag} heap_free_bytes={free} heap_min_free_bytes={min_free} main_stack_configured_bytes={} main_stack_unused_bytes={stack_unused}",
        sys::CONFIG_ESP_MAIN_TASK_STACK_SIZE
    );
}
