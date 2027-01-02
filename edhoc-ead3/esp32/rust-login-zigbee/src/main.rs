//! E3 over Zigbee on the Seeed XIAO ESP32-C6 (xiao-c6-c): complete ZK-ARCHE logins against `zkead serve`,
//! relayed by a second XIAO ESP32-C6 (esp32/rust-zigbee-node, Zigbee coordinator, on the gateway's USB) and
//! scripts/zigbee_bridge.py. The device joins as a Zigbee router. Each EDHOC message goes as APS unicast
//! frames of at most 64 bytes: [0xA0|index, login_seq] + message, or fragments [0xB0|index, seq, k<<4|n] +
//! chunk (radio154-common/frag.rs); each frame waits for its APSDE-DATA.confirm. Login loop:
//! login.rs.
#[path = "../../radio154-common/frag.rs"]
mod frag;
mod login;
#[path = "../../radio154-common/zigbee.rs"]
mod zigbee;

use esp_idf_svc::sys;
use std::io;
use std::time::{Duration, Instant};

include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

struct ZigbeeRadio;

impl login::Radio for ZigbeeRadio {
    fn max_packet(&self) -> usize {
        zigbee::MAX_PACKET
    }
    fn send(&mut self, p: &[u8]) -> io::Result<u64> {
        let (st, us) = zigbee::send(p);
        if st != 0 {
            return Err(io::Error::other(format!("aps send status {st}")));
        }
        Ok(us as u64)
    }
    fn recv(&mut self, timeout: Duration) -> io::Result<Option<login::Rx>> {
        let ms = timeout.as_millis().clamp(1, u32::MAX as u128) as u32;
        Ok(zigbee::recv(ms).map(|f| login::Rx {
            data: f.data,
            rssi: 127,
            lqi: f.lqi,
        }))
    }
    fn counters(&mut self) -> Vec<(&'static str, u32)> {
        let c = zigbee::counters();
        vec![
            ("aps_tx", c[0]),
            ("aps_tx_fail", c[1]),
            ("aps_rx", c[2]),
            ("aps_rx_dropped", c[3]),
        ]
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
    let mode = if DEV_SECRET.is_some() {
        "edhoc+policy+role"
    } else {
        "edhoc"
    };
    println!(
        "# board=seeed-xiao-esp32c6 chip=esp32c6 cpu_mhz={mhz} ieee802154_mac={} (no LoRa module)",
        mac.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    println!(
        "# idf={} build=release opt-level=3",
        env!("ESP_IDF_VERSION", "unknown")
    );
    println!("# campaign={CAMPAIGN} mode={mode} gateway={GATEWAY} warmup={WARMUP} runs={RUNS}");
    println!("# radio={}", zigbee::DESC);
    println!("# antenna=onboard ceramic (GPIO3 low = RF switch on, GPIO14 low = onboard)");
    println!("# framing=APS frames of <= {} B: [0xA0|msg_index, login_seq]+message, or fragments [0xB0|msg_index, login_seq, k<<4|n]+chunk (<= {} B); each frame waits for APSDE-DATA.confirm; no app retransmission; rx_timeout_s=10", zigbee::MAX_PACKET, zigbee::MAX_PACKET - 3);
    println!("# column_note connect_us=sum of device APS request-to-confirm times in us; rssi_dbm=last accepted APS frame LQI (0..255, unitless, not dBm; '# zigbee run=' rx_rssi_dbm=127 means not reported); '# zigbee run=' tx_us = sum of APS request->confirm times per message, aps_* = APS counter deltas over the login");
    println!("# rng_note=esp_fill_random with the 802.15.4 radio enabled");
    println!("# version_store=in_ram_for_campaign (not persisted to flash)");
    println!("# timer=std::time::Instant (esp_timer, microsecond resolution)");
    login::mem_report("boot");
    let t = Instant::now();
    let st = zigbee::start(false);
    println!(
        "# zigbee_up_ms={} state={st} {}",
        t.elapsed().as_millis(),
        zigbee::net_info()
    );
    if st != 1 {
        println!("# FAILED zigbee join");
        println!("# DONE");
        idle();
    }
    println!(
        "# transport=zigbee channel={} pan=0x{:04x}",
        unsafe { zigbee::zk_zb_channel() },
        unsafe { zigbee::zk_zb_pan_id() }
    );
    login::mem_report("zigbee_up");
    let c = login::Campaign {
        transport: "zigbee",
        runs: RUNS,
        warmup: WARMUP,
        cred_i: CRED_I,
        i_key: I_KEY,
        cred_r: CRED_R,
        dev_secret: DEV_SECRET,
        owner_pub: OWNER_PUB,
    };
    let failures = login::run(&mut ZigbeeRadio, &c);
    println!("# failures_including_warmup={failures}");
    login::mem_report("end");
    println!("# DONE");
    idle();
}
