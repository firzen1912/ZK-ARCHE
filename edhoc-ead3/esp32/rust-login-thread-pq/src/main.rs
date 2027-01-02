//! Experimental ML-KEM-768 login (src/pq.rs) over Thread on the Seeed XIAO ESP32-C6 (xiao-c6-a), against
//! `zkead serve --pq 1`. Copy of esp32/rust-login-thread; only the login loop differs (src/login_pq.rs).
//! Original description: complete ZK-ARCHE logins against `zkead serve`,
//! relayed by a second XIAO ESP32-C6 (esp32/rust-thread-node, Thread leader, on the gateway's USB) and
//! scripts/radio154_bridge.py. The device is a Thread child (rx-on-when-idle, not router-eligible) of the leader.
//! Each EDHOC message is one UDP datagram [0xA0|index, login_seq] + message to the leader's anycast locator
//! (OpenThread UDP, no lwIP); 6LoWPAN fragments it over 802.15.4 frames. Login loop: radio154-common/login.rs.
#[path = "../../radio154-common/frag.rs"]
mod frag;
#[path = "login_pq.rs"]
mod login;
#[path = "../../radio154-common/thread.rs"]
mod thread;

use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::sys;
use std::io;
use std::time::{Duration, Instant};

include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

/// Packets of <= 1024 B incl. header (same as rust-login-thread). The PQ message_2 (EK in EAD_2) and message_3
/// (CT in EAD_3) are longer, so they go as frag.rs fragments of <= 1024 B.
const MAX_PACKET: usize = 1024;

struct ThreadRadio {
    leader: [u8; 16],
}

impl login::Radio for ThreadRadio {
    fn max_packet(&self) -> usize {
        MAX_PACKET
    }
    fn send(&mut self, p: &[u8]) -> io::Result<u64> {
        let t = Instant::now();
        let st = thread::send(&self.leader, thread::NODE_PORT, p);
        if st != 0 {
            return Err(io::Error::other(format!("otUdpSend error {st}")));
        }
        Ok(t.elapsed().as_micros() as u64)
    }
    fn recv(&mut self, timeout: Duration) -> io::Result<Option<login::Rx>> {
        let ms = timeout.as_millis().clamp(1, u32::MAX as u128) as u32;
        Ok(thread::recv(ms).map(|d| login::Rx { data: d.data, rssi: d.rssi, lqi: d.lqi }))
    }
    fn counters(&mut self) -> Vec<(&'static str, u32)> {
        let c = thread::mac_counters();
        vec![("mac_tx", c[0]), ("mac_tx_retry", c[1]), ("mac_tx_err", c[2]), ("mac_rx", c[3])]
    }
}

fn idle() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn main() {
    sys::link_patches();
    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let mut mac = [0u8; 8];
    unsafe { sys::esp_read_mac(mac.as_mut_ptr(), sys::esp_mac_type_t_ESP_MAC_IEEE802154) };
    let mode = "edhoc+policy+role+mlkem768";
    println!("# board=seeed-xiao-esp32c6 chip=esp32c6 cpu_mhz={mhz} ieee802154_mac={} (Wio-SX1262 stacked, unused, pins not driven)", thread::hex(&mac));
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    println!("# campaign={CAMPAIGN} mode={mode} gateway={GATEWAY} warmup={WARMUP} runs={RUNS}");
    println!("# transport=thread {}", thread::DESC);
    println!("# pq=ml-kem-768 (RustCrypto ml-kem 0.2, src/pq.rs): gateway keygen per login, device encapsulates");
    println!("# antenna=onboard ceramic (GPIO3 low = RF switch on, GPIO14 low = onboard)");
    println!("# framing=one UDP datagram [0xA0|msg_index, login_seq]+message to the leader ALOC fd5a:4b00:15::ff:fe00:fc00 port 49100 (max {MAX_PACKET} B; longer messages as fragments [0xB0|msg_index, login_seq, k<<4|n]+chunk, radio154-common/frag.rs); 6LoWPAN fragmentation below; no app retransmission; rx_timeout_s=10");
    println!("# column_note connect_us=empty (no connection); rssi_dbm=RSSI (dBm, OpenThread average over the datagram's 6LoWPAN fragments) of the last datagram received in the login (message_4 on success); '# thread run=' mac_* = OpenThread MAC counter deltas over the login (all frames incl. MLE)");
    println!("# rng_note=esp_fill_random with the 802.15.4 radio enabled");
    println!("# version_store=in_ram_for_campaign (not persisted to flash)");
    login::mem_report("boot");
    let p = Peripherals::take().expect("peripherals");
    let (_drv, role, ms) = match thread::bring_up(p.modem, false, Duration::from_secs(120)) {
        Ok(x) => x,
        Err(e) => {
            println!("# FAILED thread up: {e}");
            println!("# DONE");
            idle();
        }
    };
    let mut eid = [0u8; 16];
    unsafe { thread::zk_thread_ml_eid(eid.as_mut_ptr()) };
    println!(
        "# thread_up_ms={ms} role={} rloc16=0x{:04x} parent_rloc16=0x{:04x} ml_eid={}",
        thread::role_name(role),
        unsafe { thread::zk_thread_rloc16() },
        unsafe { thread::zk_thread_parent_rloc16() },
        thread::hex(&eid)
    );
    login::mem_report("thread_up");
    let mut radio = ThreadRadio { leader: thread::leader_aloc() };
    let c = login::Campaign {
        transport: "thread",
        runs: RUNS,
        warmup: WARMUP,
        cred_i: CRED_I,
        i_key: I_KEY,
        cred_r: CRED_R,
        dev_secret: DEV_SECRET,
        owner_pub: OWNER_PUB,
    };
    let failures = login::run(&mut radio, &c);
    println!("# failures_including_warmup={failures} udp_dropped={}", unsafe { thread::zk_udp_dropped() });
    login::mem_report("end");
    println!("# DONE");
    idle();
}
