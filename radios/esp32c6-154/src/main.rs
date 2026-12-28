//! ZK-ARCHE logins over raw IEEE 802.15.4 (the radio layer under Zigbee and Thread) on the XIAO ESP32-C6.
//! Default build: the device, running the unchanged `zk_ead3` login over the reliable link (radio-login).
//! `--no-default-features --features gateway`: the USB gateway (same serial protocol as the LoRa one, so
//! radios/scripts/lora_bridge.py relays it to `zkead serve`).
//!
//! Frames: IEEE 802.15.4-2003 data frames, PAN ID compression, broadcast short addresses, on one channel:
//! `FCF(0x41 0x88) | seq | PAN(0x5A4B) | dst 0xFFFF | src | payload (<= 100 B) | FCS`. No MAC ACK: the link layer
//! acknowledges and resends. The driver's callbacks run in an ISR, so frames cross into tasks via a FreeRTOS queue.

use esp_idf_svc::sys;
use lora_link::{Link, LinkConfig, Radio};
use std::io;
use std::sync::atomic::{AtomicI8, Ordering};
use std::time::{Duration, Instant};

include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

const CHANNEL: u8 = 15;
const PAN_ID: u16 = 0x5A4B;
const MHR: usize = 9; // FCF 2 + seq 1 + PAN 2 + dst 2 + src 2
const FCS: usize = 2;
const MAX_PAYLOAD: usize = 100;

#[repr(C)]
struct FrameInfo {
    pending: bool,
    process: bool,
    channel: u8,
    rssi: i8,
    lqi: u8,
    timestamp: u64,
    mpf_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RxItem {
    len: u8,
    rssi: i8,
    data: [u8; 127],
}

extern "C" {
    fn esp_ieee802154_enable() -> i32;
    fn esp_ieee802154_set_channel(channel: u8) -> i32;
    fn esp_ieee802154_set_txpower(power: i8) -> i32;
    fn esp_ieee802154_set_panid(panid: u16) -> i32;
    fn esp_ieee802154_set_short_address(addr: u16) -> i32;
    fn esp_ieee802154_set_promiscuous(enable: bool) -> i32;
    fn esp_ieee802154_set_rx_when_idle(enable: bool) -> i32;
    fn esp_ieee802154_receive() -> i32;
    fn esp_ieee802154_transmit(frame: *const u8, cca: bool) -> i32;
    fn esp_ieee802154_receive_handle_done(frame: *const u8) -> i32;
}

static mut RX_QUEUE: sys::QueueHandle_t = core::ptr::null_mut();
mod tx;
// IDF v5.5.5 esp_ieee802154_dev.c retains the caller's pointer in
// s_tx_frame and passes it to done/failed. Never recycle on timeout.
static TX: tx::Slot = tx::Slot::new();
static LAST_RSSI: AtomicI8 = AtomicI8::new(0);

/// Called by the driver in ISR context for every received frame.
#[no_mangle]
#[link_section = ".iram1.zk154_rx"]
pub extern "C" fn esp_ieee802154_receive_done(frame: *mut u8, info: *mut FrameInfo) {
    unsafe {
        let len = *frame as usize; // PSDU length including FCS
        let mut item = RxItem { len: 0, rssi: (*info).rssi, data: [0; 127] };
        if (MHR + FCS..=127).contains(&len) {
            item.len = len as u8;
            core::ptr::copy_nonoverlapping(frame.add(1), item.data.as_mut_ptr(), len);
            let mut woken: sys::BaseType_t = 0;
            sys::xQueueGenericSendFromISR(RX_QUEUE, &item as *const RxItem as *const _, &mut woken, 0);
        }
        esp_ieee802154_receive_handle_done(frame);
    }
}

#[no_mangle]
#[link_section = ".iram1.zk154_txd"]
pub extern "C" fn esp_ieee802154_transmit_done(frame: *const u8, _ack: *const u8, _info: *mut FrameInfo) {
    TX.finish(frame);
}

#[no_mangle]
#[link_section = ".iram1.zk154_txf"]
pub extern "C" fn esp_ieee802154_transmit_failed(frame: *const u8, _error: u32) {
    TX.finish(frame);
}

struct Ieee154 {
    generation: u32,
    seq: u8,
    short_addr: u16,
    last_rssi: i16,
}

impl Ieee154 {
    fn new(short_addr: u16) -> io::Result<Self> {
        unsafe {
            RX_QUEUE = sys::xQueueGenericCreate(16, core::mem::size_of::<RxItem>() as u32, 0);
            if RX_QUEUE.is_null() {
                return Err(io::Error::other("rx queue"));
            }
            let check = |r: i32, what: &str| if r == 0 { Ok(()) } else { Err(io::Error::other(format!("{what}: {r}"))) };
            check(esp_ieee802154_enable(), "enable")?;
            check(esp_ieee802154_set_channel(CHANNEL), "channel")?;
            check(esp_ieee802154_set_txpower(10), "txpower")?;
            check(esp_ieee802154_set_panid(PAN_ID), "panid")?;
            check(esp_ieee802154_set_short_address(short_addr), "short address")?;
            check(esp_ieee802154_set_promiscuous(true), "promiscuous")?;
            check(esp_ieee802154_set_rx_when_idle(true), "rx when idle")?;
            check(esp_ieee802154_receive(), "receive")?;
        }
        println!("# ieee802154_ok channel={CHANNEL} pan=0x{PAN_ID:04x} short=0x{short_addr:04x} txpower_dbm=10");
        Ok(Ieee154 { generation: 0, seq: 0, short_addr, last_rssi: 0 })
    }
}

impl Radio for Ieee154 {
    fn max_frame(&self) -> usize {
        MAX_PAYLOAD
    }

    fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_PAYLOAD {
            return Err(io::Error::other("frame too long"));
        }
        let mut f = Vec::with_capacity(1 + MHR + payload.len() + FCS);
        f.push((MHR + payload.len() + FCS) as u8);
        f.extend_from_slice(&[0x41, 0x88, self.seq]);
        f.extend_from_slice(&PAN_ID.to_le_bytes());
        f.extend_from_slice(&0xFFFFu16.to_le_bytes());
        f.extend_from_slice(&self.short_addr.to_le_bytes());
        f.extend_from_slice(payload);
        f.extend_from_slice(&[0, 0]); // FCS slot, filled in by hardware
        self.seq = self.seq.wrapping_add(1);
        // IDF tx_init replaces s_tx_frame BEFORE stopping the old operation.
        // Never submit a second frame until the previous callback has arrived.
        let ptr = TX.submit(f, self.generation.wrapping_add(2))
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "TX callback outstanding"))?;
        self.generation = self.generation.wrapping_add(2);
        if unsafe { esp_ieee802154_transmit(ptr, true) } != 0 {
            TX.finish(ptr); // rejected synchronously
            return Err(io::Error::other("transmit"));
        }
        let t = Instant::now();
        while !TX.completed(self.generation) {
            if t.elapsed() >= Duration::from_millis(100) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "802.15.4 TX"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // CCA failure also ends ownership. Treat as loss for link-layer retry.
        Ok(())
    }

    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ticks = (left.as_millis() as u32 * sys::configTICK_RATE_HZ / 1000).max(1);
            let mut item = RxItem { len: 0, rssi: 0, data: [0; 127] };
            let got = unsafe { sys::xQueueReceive(RX_QUEUE, &mut item as *mut RxItem as *mut _, ticks) } != 0;
            if !got {
                return Ok(None);
            }
            let len = item.len as usize;
            let d = &item.data[..len];
            // Our data frames only: FCF, PAN ID, and not our own transmission.
            let pan = u16::from_le_bytes([d[3], d[4]]);
            let src = u16::from_le_bytes([d[7], d[8]]);
            if d[0] == 0x41 && d[1] == 0x88 && pan == PAN_ID && src != self.short_addr {
                self.last_rssi = item.rssi as i16;
                LAST_RSSI.store(item.rssi, Ordering::Relaxed);
                return Ok(Some(d[MHR..len - FCS].to_vec()));
            }
            if left.is_zero() {
                return Ok(None);
            }
        }
    }
}

impl radio_login::Quality for Ieee154 {
    fn rssi_dbm(&self) -> i16 {
        self.last_rssi
    }
    fn snr_db(&self) -> i8 {
        0 // 802.15.4 reports RSSI and LQI, not SNR
    }
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    let gateway = cfg!(feature = "gateway");
    println!("# board=seeed-xiao-esp32c6 riscv role={}", if gateway { "gateway" } else { "device" });
    let seed = unsafe {
        sys::bootloader_random_enable();
        sys::esp_random()
    };
    println!("# rng_note=bootloader_random_enable (Wi-Fi/BLE off; SAR ADC entropy source on; 802.15.4 radio on)");
    let radio = Ieee154::new(if gateway { 0x0001 } else { 0x0002 }).expect("802.15.4 init");
    // 250 kbit/s: a 109-byte frame is ~3.5 ms on air; allow for the peer's processing.
    let cfg = LinkConfig { ack_timeout: Duration::from_millis(60), max_retries: 12 };
    let mut link = Link::with_seed(radio, cfg, seed);
    #[cfg(feature = "gateway")]
    radio_login::gateway::run(&mut link);
    #[cfg(not(feature = "gateway"))]
    {
        let c = radio_login::device::Campaign { name: CAMPAIGN, gateway: GATEWAY, runs: RUNS, warmup: WARMUP, cred_i: CRED_I,
            i_key: I_KEY, cred_r: CRED_R, dev_secret: DEV_SECRET, owner_pub: OWNER_PUB };
        radio_login::device::run(&mut link, &c, "ieee802.15.4 ch15 250 kbit/s (esp32-c6)");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}
