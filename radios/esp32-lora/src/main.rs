//! ZK-ARCHE logins over LoRa (Wio-SX1262 for XIAO on a XIAO ESP32-S3). Default build: the device, running the
//! unchanged `zk_ead3` login over a reliable LoRa link (radio-login). `--no-default-features --features gateway`:
//! the USB gateway relaying the link to scripts/lora_bridge.py and `zkead serve`.

mod sx1262;

use esp_idf_svc::hal::gpio::{PinDriver, Pull};
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::hal::spi::{config::Config as SpiConfig, SpiDeviceDriver, SpiDriver, SpiDriverConfig};
use esp_idf_svc::hal::units::FromValueType;
use esp_idf_svc::sys;
use lora_link::{Link, LinkConfig};
use std::time::Duration;
use sx1262::{LoraParams, Sx1262};

include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

impl radio_login::Quality for Sx1262<'_> {
    fn rssi_dbm(&self) -> i16 {
        self.last_rssi_dbm
    }
    fn snr_db(&self) -> i8 {
        self.last_snr_db
    }
}

fn radio<'d>(p: Peripherals) -> Sx1262<'d> {
    let pins = p.pins;
    let driver = SpiDriver::new(p.spi2, pins.gpio7, pins.gpio9, Some(pins.gpio8), &SpiDriverConfig::new()).expect("spi");
    let spi = SpiDeviceDriver::new(driver, Some(pins.gpio4), &SpiConfig::new().baudrate(8.MHz().into())).expect("spi device");
    let busy = PinDriver::input(pins.gpio2, Pull::Floating).expect("busy");
    let reset = PinDriver::output(pins.gpio3).expect("reset");
    let rf_sw = PinDriver::output(pins.gpio5).expect("rf switch");
    let mut r = Sx1262::new(spi, busy, reset, rf_sw, LoraParams::default()).expect("sx1262 init");
    match r.check() {
        Ok(0) => println!("# sx1262_ok freq_hz=915000000 sf=7 bw_khz=125 cr=4/5 power_dbm=14 tcxo_v=1.8"),
        Ok(e) => println!("# sx1262_device_errors=0x{e:04x} (bit 5 = TCXO/XOSC start: try another TCXO voltage)"),
        Err(e) => println!("# sx1262_check_failed {e}"),
    }
    r
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    println!("# board=seeed-xiao-esp32s3 + wio-sx1262 role={}", if cfg!(feature = "gateway") { "gateway" } else { "device" });
    // ESP32 2.4 GHz radio is off in this build: enable the bootloader entropy source for a true RNG.
    let seed = unsafe {
        sys::bootloader_random_enable();
        sys::esp_random()
    };
    println!("# rng_note=bootloader_random_enable (2.4 GHz radio off; SAR ADC entropy source on)");
    // SF7/125 kHz: a 200-byte frame is ~0.33 s on air; wait for the ACK a bit more than one frame + turnaround.
    let cfg = LinkConfig { ack_timeout: Duration::from_millis(900), max_retries: 8 };
    let mut link = Link::with_seed(radio(Peripherals::take().expect("peripherals")), cfg, seed);
    #[cfg(feature = "gateway")]
    radio_login::gateway::run(&mut link);
    #[cfg(not(feature = "gateway"))]
    {
        let c = radio_login::device::Campaign { name: CAMPAIGN, gateway: GATEWAY, runs: RUNS, warmup: WARMUP, cred_i: CRED_I,
            i_key: I_KEY, cred_r: CRED_R, dev_secret: DEV_SECRET, owner_pub: OWNER_PUB };
        radio_login::device::run(&mut link, &c, "lora sx1262 915 MHz SF7/125 kHz");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}
