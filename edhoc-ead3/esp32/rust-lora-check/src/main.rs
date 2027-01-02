//! Step 0 radio check for the LoRa login: Seeed XIAO ESP32S3 Plus + Wio-SX1262 for XIAO.
//! One firmware for both boards. It resets and configures the SX1262, prints GetStatus, the sync
//! word registers (0x0740/0x0741, reset value 0x14 0x24) and the device errors, then:
//!   * xiao-s3-a (base MAC 10:b4:1d:e8:87:b8) sends 20 pings, one per second, and waits 2 s for each pong;
//!   * any other board answers every ping with a pong.
//! Every packet prints RSSI/SNR as reported by GetPacketStatus and the SetTx->TxDone time.

#[path = "../../lora-common/sx1262.rs"]
mod sx1262;

use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::sys;
use std::time::Duration;
use sx1262::{RxResult, Sx1262};

const PINGER_MAC: [u8; 6] = [0x10, 0xb4, 0x1d, 0xe8, 0x87, 0xb8];

fn idle() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// Raw-GPIO diagnostics before the SPI driver takes the pins: BUSY behaviour around a reset pulse,
/// pull-up/pull-down readings of MISO/BUSY/DIO1, and a bit-banged GetStatus + ReadRegister(0x0740).
fn diag() {
    use sys::*;
    const SCK: i32 = 7; const MOSI: i32 = 9; const MISO: i32 = 8; const NSS: i32 = 5;
    const RST: i32 = 3; const BUSY: i32 = 4; const DIO1: i32 = 2;
    unsafe {
        for p in [SCK, MOSI, NSS, RST] { gpio_reset_pin(p); gpio_set_direction(p, gpio_mode_t_GPIO_MODE_OUTPUT); }
        for p in [MISO, BUSY, DIO1] { gpio_reset_pin(p); gpio_set_direction(p, gpio_mode_t_GPIO_MODE_INPUT); }
        gpio_set_level(NSS, 1); gpio_set_level(SCK, 0); gpio_set_level(RST, 1);
        for (name, pull) in [("pullup", gpio_pull_mode_t_GPIO_PULLUP_ONLY), ("pulldown", gpio_pull_mode_t_GPIO_PULLDOWN_ONLY)] {
            for p in [MISO, BUSY, DIO1] { gpio_set_pull_mode(p, pull); }
            esp_rom_delay_us(2000);
            println!("# diag {name} miso={} busy={} dio1={}", gpio_get_level(MISO), gpio_get_level(BUSY), gpio_get_level(DIO1));
        }
        for p in [MISO, BUSY, DIO1] { gpio_set_pull_mode(p, gpio_pull_mode_t_GPIO_FLOATING); }
        gpio_set_level(RST, 0); esp_rom_delay_us(1000);
        let during = gpio_get_level(BUSY);
        gpio_set_level(RST, 1);
        let mut trace = String::new();
        for _ in 0..40 { trace.push(if gpio_get_level(BUSY) != 0 { '1' } else { '0' }); esp_rom_delay_us(250); }
        println!("# diag busy_during_reset={during} busy_after_reset_every_250us={trace}");
        let xfer = |out: &[u8]| -> Vec<u8> {
            while gpio_get_level(BUSY) != 0 {}
            gpio_set_level(NSS, 0); esp_rom_delay_us(2);
            let mut res = Vec::new();
            for &b in out {
                let mut r = 0u8;
                for i in (0..8).rev() {
                    gpio_set_level(MOSI, ((b >> i) & 1) as u32); esp_rom_delay_us(2);
                    gpio_set_level(SCK, 1); esp_rom_delay_us(2);
                    r = (r << 1) | gpio_get_level(MISO) as u8;
                    gpio_set_level(SCK, 0);
                }
                res.push(r);
            }
            esp_rom_delay_us(2); gpio_set_level(NSS, 1); esp_rom_delay_us(50);
            res
        };
        println!("# diag bitbang GetStatus -> {:02x?}", xfer(&[0xC0, 0x00]));
        println!("# diag bitbang ReadRegister(0x0740) -> {:02x?}", xfer(&[0x1D, 0x07, 0x40, 0x00, 0x00, 0x00]));
        for p in [SCK, MOSI, MISO, NSS, RST, BUSY, DIO1] { gpio_reset_pin(p); }
    }
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    let mut mac = [0u8; 6];
    unsafe { sys::esp_efuse_mac_get_default(mac.as_mut_ptr()) };
    let macs = mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    let pinger = mac == PINGER_MAC;
    println!("# lora_check mac={macs} role={}", if pinger { "pinger" } else { "ponger" });
    println!("# radio {}", sx1262::RADIO_DESC);

    diag();
    let p = Peripherals::take().expect("peripherals");
    let pins = p.pins;
    let mut r = Sx1262::new(p.spi2, pins.gpio7, pins.gpio9, pins.gpio8, pins.gpio5, pins.gpio3, pins.gpio4, pins.gpio2, pins.gpio6)
        .expect("spi init");
    if let Err(e) = r.hard_reset() {
        println!("# FAILED reset: {e}");
        idle();
    }
    let st = r.get_status();
    let sw = (r.read_register(sx1262::REG_SYNC_WORD_MSB), r.read_register(sx1262::REG_SYNC_WORD_MSB + 1));
    println!("# after_reset status={st:02x?} sync_word_regs={:02x?} {:02x?} (expect 14 24)", sw.0, sw.1);
    if let Err(e) = r.init() {
        println!("# FAILED init: {e}");
        idle();
    }
    let st = r.get_status();
    let errs = r.get_device_errors();
    let sw = (r.read_register(sx1262::REG_SYNC_WORD_MSB), r.read_register(sx1262::REG_SYNC_WORD_MSB + 1));
    println!(
        "# after_init status={st:02x?} device_errors={errs:04x?} sync_word_regs={:02x?} {:02x?}",
        sw.0, sw.1
    );
    let mut bad = 0u32;

    if pinger {
        let (mut sent, mut got) = (0, 0);
        for n in 0..20u32 {
            std::thread::sleep(Duration::from_secs(1));
            let msg = format!("ping {n}");
            match r.transmit(msg.as_bytes()) {
                Ok(us) => {
                    sent += 1;
                    println!("# tx {msg} len={} tx_us={us}", msg.len());
                }
                Err(e) => {
                    println!("# tx_error {e}");
                    continue;
                }
            }
            match r.receive(Duration::from_secs(2), &mut bad) {
                Ok(Some(p)) => {
                    got += 1;
                    println!(
                        "# rx \"{}\" len={} rssi_dbm={} snr_db={}",
                        String::from_utf8_lossy(&p.data),
                        p.data.len(),
                        p.rssi_dbm,
                        p.snr_db
                    );
                }
                Ok(None) => println!("# rx_timeout after ping {n}"),
                Err(e) => println!("# rx_error {e}"),
            }
        }
        println!("# SUMMARY pings_sent={sent} pongs_received={got} bad_packets={bad}");
        // A 255-byte packet once, to confirm the largest frame goes through.
        let big = vec![0xA5u8; 255];
        match r.transmit(&big) {
            Ok(us) => println!("# tx 255-byte packet tx_us={us}"),
            Err(e) => println!("# tx_error 255: {e}"),
        }
        match r.receive(Duration::from_secs(3), &mut bad) {
            Ok(Some(p)) => println!("# rx \"{}\" rssi_dbm={} snr_db={}", String::from_utf8_lossy(&p.data), p.rssi_dbm, p.snr_db),
            _ => println!("# rx_timeout after 255-byte packet"),
        }
        println!("# DONE");
        idle();
    }

    r.start_rx().expect("rx");
    loop {
        match r.poll_rx() {
            Ok(RxResult::Packet(p)) => {
                let text = if p.data.len() == 255 {
                    format!("got255 ok={}", p.data.iter().all(|b| *b == 0xA5))
                } else {
                    String::from_utf8_lossy(&p.data).into_owned()
                };
                println!("# rx \"{text}\" len={} rssi_dbm={} snr_db={}", p.data.len(), p.rssi_dbm, p.snr_db);
                let reply = format!("pong [{text}] rssi={} snr={}", p.rssi_dbm, p.snr_db);
                match r.transmit(reply.as_bytes()) {
                    Ok(us) => println!("# tx pong len={} tx_us={us}", reply.len()),
                    Err(e) => println!("# tx_error {e}"),
                }
                r.start_rx().expect("rx");
            }
            Ok(RxResult::Bad(irq)) => println!("# rx_bad irq={irq:04x}"),
            Ok(RxResult::None) => {}
            Err(e) => println!("# rx_error {e}"),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
