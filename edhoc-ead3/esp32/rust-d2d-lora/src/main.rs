//! TASK C (device-to-device): copy of esp32/rust-login-lora whose login is `run_peer_initiator`: the peer
//! (responder, reached through the LoRa bridge and the NUC, which only forward bytes) proves its own role in
//! EAD_4, verified here against PEER_RECORD; this device proves its role in EAD_3 as usual. Extra CSV columns
//! at the end: ead4, peer_verify_us.
//!
//! E3 over LoRa on the Seeed XIAO ESP32-S3 Plus with a header-stacked Wio-SX1262: complete ZK-ARCHE
//! logins against `zkead serve`, relayed by a second XIAO (esp32/rust-lora-bridge) and
//! scripts/lora_bridge.py on the gateway host. Same login code as esp32/rust-login
//! (`zk_ead3::flow::run_initiator`); only the transport differs.
//!
//! LoRa packet = 2-byte header + one EDHOC message, so it is exactly as long as the TCP frame
//! rust-login sends (whose 2-byte length prefix this header replaces):
//!   byte 0: 0xA0 | message index (1 = message_1 ... 4 = message_4)
//!   byte 1: login sequence number (login counter mod 256, warm-ups included)
//!   then the message bytes, unchanged. Max 253 bytes (255-byte LoRa payload); a longer message
//!   (message_3 with 4 roles) is sent as fragments [0xB0|index, seq, k<<4|n] + chunk
//!   (esp32/lora-common/frag.rs), so packets of short messages are unchanged.
//! Packets with another index or sequence number (stale or foreign) are ignored and counted.
//! There are no retransmissions: a lost packet fails that login (10 s receive timeout).
//!
//! CSV output: identical columns to rust-login. Two columns are repurposed (documented in the
//! `# column_note` line): connect_us = device LoRa transmit time of this login (sum of SetTx->TxDone
//! for message_1 and message_3, 1 ms polling), rssi_dbm = SX1262 packet RSSI of the last packet the
//! device received in this login (message_4 on success; 0.5 dB steps). Per-login SNR and per-message
//! times are printed as `# lora run=...` comment lines.

#[path = "../../lora-common/sx1262.rs"]
mod sx1262;
#[path = "../../lora-common/frag.rs"]
mod frag;

use curve25519_dalek::scalar::Scalar;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::sys;
use std::io;
use std::time::{Duration, Instant};
use sx1262::Sx1262;
use zk_ead3::flow::{run_peer_initiator, Channel, InitiatorConfig, PeerCheck, RoleClaim, VersionStore, DEFAULT_K_MIN};
use zk_ead3::owner::OwnerPublic;
use zk_ead3::role_proof::{self, RoleSecret};

include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

const RX_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Stats {
    tx_us: Vec<u64>,
    tx_frags: Vec<u32>,
    rx: Vec<(f32, f32)>,
    rx_frags: Vec<u32>,
    ignored: u32,
    bad_crc: u32,
}

struct LoraChannel<'a> {
    radio: &'a mut Sx1262,
    seq: u8,
    next_tx: u8,
    next_rx: u8,
    stats: Stats,
}

impl Channel for LoraChannel<'_> {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let pkts = frag::packets(self.next_tx, self.seq, msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut us = 0;
        for (k, p) in pkts.iter().enumerate() {
            if k > 0 {
                std::thread::sleep(Duration::from_millis(frag::FRAG_GAP_MS));
            }
            us += self.radio.transmit(p).map_err(|e| io::Error::other(e.to_string()))?;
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
            let mut bad = 0;
            let p = self.radio.receive(left, &mut bad).map_err(|e| io::Error::other(e.to_string()))?;
            self.stats.bad_crc += bad;
            let Some(p) = p else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("lora rx timeout waiting for message_{} ({} fragments received)", self.next_rx, re.fragments),
                ));
            };
            match re.accept(&p.data) {
                frag::Accept::Done(msg) => {
                    self.stats.rx.push((p.rssi_dbm, p.snr_db));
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

fn mem_report(tag: &str) {
    let min_free = unsafe { sys::esp_get_minimum_free_heap_size() };
    let free = unsafe { sys::esp_get_free_heap_size() };
    let int_min = unsafe { sys::heap_caps_get_minimum_free_size(sys::MALLOC_CAP_INTERNAL) };
    let int_free = unsafe { sys::heap_caps_get_free_size(sys::MALLOC_CAP_INTERNAL) };
    let int_total = unsafe { sys::heap_caps_get_total_size(sys::MALLOC_CAP_INTERNAL) };
    let all_total = unsafe { sys::heap_caps_get_total_size(sys::MALLOC_CAP_DEFAULT) };
    // ESP-IDF's FreeRTOS reports the stack high-water mark in bytes (StackType_t is 1 byte).
    let stack_unused = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    let name = unsafe { std::ffi::CStr::from_ptr(sys::pcTaskGetName(std::ptr::null_mut())) };
    println!(
        "# mem_{tag} heap_total_bytes={all_total} heap_free_bytes={free} heap_min_free_bytes={min_free} \
         internal_total_bytes={int_total} internal_free_bytes={int_free} internal_min_free_bytes={int_min} \
         task={} main_stack_configured_bytes={} main_stack_unused_bytes={stack_unused}",
        name.to_string_lossy(),
        sys::CONFIG_ESP_MAIN_TASK_STACK_SIZE
    );
}

fn idle() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = unsafe { sys::esp_psram_get_size() };
    let mode = "edhoc+policy+role+peer";
    let mut mac = [0u8; 6];
    unsafe { sys::esp_efuse_mac_get_default(mac.as_mut_ptr()) };
    let macs = mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    println!("# board=seeed-xiao-esp32s3-plus+wio-sx1262(header-stacked) chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram} mac={macs}");
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    println!("# campaign={CAMPAIGN} mode={mode} gateway={GATEWAY} warmup={WARMUP} runs={RUNS}");
    println!("# transport=lora sf7 bw125 915MHz");
    println!("# radio {}", sx1262::RADIO_DESC);
    println!("# lora_framing=packet=[0xA0|msg_index, login_seq] + EDHOC message (same length as the TCP frame) if <=253 bytes, else fragments [0xB0|msg_index, login_seq, k<<4|n] + chunk (<=252 B, {} ms gap); no retransmission; rx_timeout_s=10", frag::FRAG_GAP_MS);
    println!("# column_note connect_us=device LoRa transmit time of the login (sum of SetTx->TxDone for message_1 and message_3, us); rssi_dbm=SX1262 packet RSSI of the last packet received in the login (message_4 on success)");
    // The ESP32's own radio is off in this build, so the bootloader entropy source is enabled for a true RNG.
    unsafe { sys::bootloader_random_enable() };
    println!("# rng_note=bootloader_random_enable (2.4 GHz radio off; SAR ADC entropy source on)");
    println!("# version_store=in_ram_for_campaign (not persisted to flash)");
    println!("# timer=std::time::Instant (esp_timer, microsecond resolution)");
    mem_report("boot");

    let p = Peripherals::take().expect("peripherals");
    let pins = p.pins;
    let mut radio =
        Sx1262::new(p.spi2, pins.gpio7, pins.gpio9, pins.gpio8, pins.gpio5, pins.gpio3, pins.gpio4, pins.gpio2, pins.gpio6)
            .expect("spi init");
    if let Err(e) = radio.init() {
        println!("# FAILED radio init: {e}");
        println!("# DONE");
        idle();
    }
    let sw = (radio.read_register(sx1262::REG_SYNC_WORD_MSB), radio.read_register(sx1262::REG_SYNC_WORD_MSB + 1));
    println!(
        "# radio_up status={:02x?} device_errors={:04x?} sync_word_regs={:02x?} {:02x?}",
        radio.get_status(),
        radio.get_device_errors(),
        sw.0,
        sw.1
    );

    let role = DEV_SECRET.map(|data| {
        let role = u64::from_be_bytes(data[..8].try_into().unwrap());
        let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(data[8..].try_into().unwrap()))
            .expect("secret blind not canonical");
        RoleClaim {
            secret: RoleSecret { role, blind },
            commitment: role_proof::commit(role, &blind),
            owner: OwnerPublic::from_bytes(OWNER_PUB.expect("owner.pub")).expect("owner public key"),
            k_min: DEFAULT_K_MIN,
        }
    });
    let cfg = InitiatorConfig { i: I_KEY, cred_i: CRED_I.to_vec(), cred_r: Some(CRED_R.to_vec()), role };
    let mut versions = VersionStore::default();
    let peer = PeerCheck::new(&OwnerPublic::from_bytes(OWNER_PUB.expect("owner.pub")).expect("owner"), PEER_RECORD)
        .expect("peer record signature");
    println!("# d2d peer_record_bytes={} (owner signature verified at boot) mode=edhoc+policy+role+peer (EAD_4 label 24)", PEER_RECORD.len());

    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us,e2e_us,rssi_dbm,ead4,peer_verify_us");
    let mut failures = 0usize;
    for run in 0..(WARMUP + RUNS) {
        let measured = run >= WARMUP;
        let r = run.wrapping_sub(WARMUP);
        let t = Instant::now();
        let mut ch = LoraChannel { radio: &mut radio, seq: run as u8, next_tx: 1, next_rx: 2, stats: Stats::default() };
        let res = run_peer_initiator(&mut ch, &cfg, &mut versions, &peer);
        let e2e_us = t.elapsed().as_micros();
        let st = ch.stats;
        let tx_sum: u64 = st.tx_us.iter().sum();
        let rssi = st.rx.last().map(|x| x.0.to_string()).unwrap_or_default();
        let lora_line = format!(
            "# lora run={run} measured={} tx_us={} tx_frags={} rx_frags={} rx_rssi_dbm={} rx_snr_db={} ignored_packets={} bad_crc_packets={}",
            measured as u8,
            st.tx_us.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(";"),
            st.tx_frags.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(";"),
            st.rx_frags.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(";"),
            st.rx.iter().map(|x| x.0.to_string()).collect::<Vec<_>>().join(";"),
            st.rx.iter().map(|x| x.1.to_string()).collect::<Vec<_>>().join(";"),
            st.ignored,
            st.bad_crc
        );
        match res {
            Ok(rep) if measured => println!(
                "client,{r},{mode},{},1,,{},{},{},{},{},{},{},{},{},{tx_sum},{e2e_us},{rssi},{},{}",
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
                    println!("client,{r},{mode},,0,\"{e}\",,,,,,,,,,{tx_sum},{e2e_us},{rssi},,");
                }
            }
        }
        println!("{lora_line}");
    }
    println!("# failures_including_warmup={failures}");
    mem_report("end");
    println!("# DONE");
    idle();
}
