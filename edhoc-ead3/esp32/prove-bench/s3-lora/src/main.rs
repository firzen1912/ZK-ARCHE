#[path = "../../bench.rs"]
mod bench;
#[allow(dead_code)]
#[path = "../../../lora-common/sx1262.rs"]
mod sx1262;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::sys;
use sx1262::Sx1262;
fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = unsafe { sys::esp_psram_get_size() };
    let mut mac = [0u8; 6];
    unsafe { sys::esp_efuse_mac_get_default(mac.as_mut_ptr()) };
    let macs = mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    println!("# board=seeed-xiao-esp32s3-plus+wio-sx1262(header-stacked) chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram} mac={macs}");
    println!(
        "# idf={} build=release opt-level=3",
        env!("ESP_IDF_VERSION", "unknown")
    );
    println!("# radio {}", sx1262::RADIO_DESC);
    unsafe { sys::bootloader_random_enable() };
    println!("# rng_note=bootloader_random_enable (2.4 GHz radio off; SAR ADC entropy source on)");
    bench::run(|| {
        let p = Peripherals::take().map_err(|e| e.to_string())?;
        let pins = p.pins;
        let mut radio = Sx1262::new(
            p.spi2, pins.gpio7, pins.gpio9, pins.gpio8, pins.gpio5, pins.gpio3, pins.gpio4,
            pins.gpio2, pins.gpio6,
        )
        .map_err(|e| e.to_string())?;
        radio.init().map_err(|e| e.to_string())?;
        radio.start_rx().map_err(|e| e.to_string())?;
        println!("# radio=continuous_rx");
        Ok(radio)
    })
}
