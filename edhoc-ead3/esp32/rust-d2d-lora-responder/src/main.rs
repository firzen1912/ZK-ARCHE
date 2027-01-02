//! ZK-ARCHE mutual authentication over LoRa, responder side.
#[path = "../../lora-common/frag.rs"]
mod frag;
#[path = "../../lora-common/sx1262.rs"]
mod sx1262;

use curve25519_dalek::scalar::Scalar;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::sys;
use std::io;
use std::time::{Duration, Instant};
use sx1262::Sx1262;
use zk_ead3::flow::{
    honest_peer_prover, run_peer_responder, unix_now, Channel, FlowError, GatewayPolicy, PeerProver, Registry,
    ResponderConfig, RoleClaim, DEFAULT_K_MIN,
};
use zk_ead3::owner::OwnerPublic;
use zk_ead3::role_proof::{self, ProofContext, RolePolicy, RoleSecret};

use rand::rngs::OsRng;
include!(concat!(env!("OUT_DIR"), "/responder_config.rs"));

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
    seq: Option<u8>,
    missed_first: bool,
    next_tx: u8,
    next_rx: u8,
    stats: Stats,
}

impl Channel for LoraChannel<'_> {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let pkts = frag::packets(self.next_tx, self.seq.expect("message_1 received"), msg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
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

        let idx = self.next_rx;
        let timeout = Duration::from_secs(if idx == 1 { 600 } else { 10 });
        let mut re = self.seq.map(|seq| frag::Reassembly::new(idx, seq));
        loop {
            let left = timeout.saturating_sub(t.elapsed());
            let packet = if left.is_zero() {
                None
            } else {
                self.radio
                    .receive(left, &mut self.stats.bad_crc)
                    .map_err(|e| io::Error::other(e.to_string()))?
            };
            let Some(p) = packet else {
                self.missed_first = idx == 1;
                return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no message_{idx}")));
            };
            if re.is_none() {
                if p.data.len() < 2 || !matches!(p.data[0], 0xA1 | 0xB1) {
                    self.stats.ignored += 1;
                    continue;
                }
                re = Some(frag::Reassembly::new(1, p.data[1]));
            }
            let assembly = re.as_mut().unwrap();
            let result = assembly.accept(&p.data);
            if matches!(result, frag::Accept::Foreign) {
                self.stats.ignored += 1;
                // A malformed first fragment must not lock us to its sequence.
                if self.seq.is_none() {
                    re = None;
                }
                continue;
            }
            self.seq = Some(p.data[1]);
            let slot = (idx / 2) as usize;
            if self.stats.rx.len() == slot {
                self.stats.rx.push((p.rssi_dbm, p.snr_db));
                self.stats.rx_frags.push(assembly.fragments);
            } else {
                self.stats.rx[slot] = (p.rssi_dbm, p.snr_db);
                self.stats.rx_frags[slot] = assembly.fragments;
            }
            if let frag::Accept::Done(msg) = result {
                self.next_rx += 2;
                return Ok(msg);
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

    let role = u64::from_be_bytes(PEER_SECRET[..8].try_into().unwrap());
    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = unsafe { sys::esp_psram_get_size() };
    let mode = "edhoc+policy+role+peer";
    let mut mac = [0u8; 6];
    unsafe { sys::esp_efuse_mac_get_default(mac.as_mut_ptr()) };
    let macs = mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    println!("# board=seeed-xiao-esp32s3-plus+wio-sx1262(header-stacked) chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram} mac={macs}");
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    println!(
        "# campaign={CAMPAIGN} mode={mode} role=responder forge={FORGE} own_role={role} warmup={WARMUP} runs={RUNS}"
    );
    println!("# transport=lora sf7 bw125 915MHz");
    println!("# radio {}", sx1262::RADIO_DESC);
    println!("# lora_framing=packet=[0xA0|msg_index, login_seq] + EDHOC message (same length as the TCP frame) if <=253 bytes, else fragments [0xB0|msg_index, login_seq, k<<4|n] + chunk (<=252 B, {} ms gap); no retransmission; m1_timeout_s=600 m3_timeout_s=10", frag::FRAG_GAP_MS);
    // The ESP32's own radio is off in this build, so the bootloader entropy source is enabled for a true RNG.
    unsafe { sys::bootloader_random_enable() };
    println!("# rng_note=bootloader_random_enable (2.4 GHz radio off; SAR ADC entropy source on)");
    println!("# timer=std::time::Instant (esp_timer, microsecond resolution)");
    mem_report("boot");

    let p = Peripherals::take().expect("peripherals");
    let pins = p.pins;
    let mut radio = Sx1262::new(
        p.spi2, pins.gpio7, pins.gpio9, pins.gpio8, pins.gpio5, pins.gpio3, pins.gpio4, pins.gpio2, pins.gpio6,
    )
    .expect("spi init");
    if let Err(e) = radio.init() {
        println!("# FAILED radio init: {e}");
        println!("# DONE");
        idle();
    }
    let sw = (
        radio.read_register(sx1262::REG_SYNC_WORD_MSB),
        radio.read_register(sx1262::REG_SYNC_WORD_MSB + 1),
    );
    println!(
        "# radio_up status={:02x?} device_errors={:04x?} sync_word_regs={:02x?} {:02x?}",
        radio.get_status(),
        radio.get_device_errors(),
        sw.0,
        sw.1
    );

    let now = unix_now();
    let owner = OwnerPublic::from_bytes(&OWNER_PUB).expect("owner public key");
    let mut registry = Registry::default();
    registry
        .insert_signed(&owner, DEV_RECORD, now)
        .expect("signed device record");
    let policy = GatewayPolicy::new(&owner, POLICY.to_vec(), CRED_R, now).expect("signed policy");
    let n = policy.policy().roles.len();
    let cfg = ResponderConfig {
        policy: Some(policy),
        ..ResponderConfig::plain(R_KEY, CRED_R.to_vec(), registry)
    };
    let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(PEER_SECRET[8..].try_into().unwrap()))
        .expect("secret blind not canonical");
    let claim = RoleClaim {
        secret: RoleSecret { role, blind },
        commitment: role_proof::commit(role, &blind),
        owner,
        k_min: DEFAULT_K_MIN,
    };
    let honest = honest_peer_prover(&claim);
    let swap = |sid: &[u8; 32], cred_r: &[u8], roles: &RolePolicy| -> Result<Vec<u8>, FlowError> {
        let mut list = roles.roles().to_vec();
        if list.contains(&claim.secret.role) {
            return Err(FlowError::Proof(role_proof::ProofError::BadPolicy));
        }
        *list.last_mut().expect("policy is never empty") = claim.secret.role;
        let swapped = RolePolicy::new(list).map_err(FlowError::Proof)?;
        let ctx = ProofContext {
            session_id: sid,
            device_cred: cred_r,
        };
        Ok(role_proof::prove(
            &mut OsRng,
            &swapped,
            &claim.secret,
            &claim.commitment,
            &ctx,
        )?)
    };
    let prover: PeerProver = if FORGE == "role-swap" { &swap } else { &honest };
    println!("side,run,seq,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,ead4,verify_us,prove4_us,total_us,kid,rssi_dbm,snr_db,forge");
    let mut failures = 0usize;
    for run in 0..(WARMUP + RUNS) {
        let measured = run >= WARMUP;
        let mut ch = LoraChannel {
            radio: &mut radio,
            seq: None,
            missed_first: false,
            next_tx: 2,
            next_rx: 1,
            stats: Stats::default(),
        };
        let outcome = run_peer_responder(&mut ch, &cfg, prover);
        let st = ch.stats;
        let seq = ch.seq.map(|v| v.to_string()).unwrap_or_default();
        let (rssi, snr) = st
            .rx
            .last()
            .map(|(r, s)| (r.to_string(), s.to_string()))
            .unwrap_or_default();
        let prefix = format!("lora-responder,{run},{seq},{mode},{n}");
        match outcome {
            Ok(r) => {
                let kid = r.kid.iter().map(|b| format!("{b:02x}")).collect::<String>();
                println!(
                    "{prefix},1,,{},{},{},{},{},{},{},{},{},{},{kid},{rssi},{snr},{FORGE}",
                    r.msg_len[0],
                    r.msg_len[1],
                    r.msg_len[2],
                    r.msg_len[3],
                    r.ead2_len,
                    r.ead3_len,
                    r.ead4_len,
                    r.verify.as_micros(),
                    r.prove4.as_micros(),
                    r.total.as_micros()
                );
            }
            Err(e) => {
                failures += 1;
                let error = if ch.missed_first {
                    "no message_1".to_string()
                } else {
                    e.to_string().replace('"', "\"\"")
                };
                println!("{prefix},0,\"{error}\",,,,,,,,,,,,{rssi},{snr},{FORGE}");
            }
        }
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
        println!("{lora_line}");
    }
    println!("# failures_including_warmup={failures}");
    mem_report("end");
    println!("# DONE");
    idle();
}
