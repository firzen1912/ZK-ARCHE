#[path = "../../bench.rs"]
mod bench;
#[allow(dead_code)]
#[path = "../../../radio154-common/thread.rs"]
mod thread;
use esp_idf_svc::sys;

fn main() {
    sys::link_patches();
    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let mut mac = [0u8; 8];
    unsafe { sys::esp_read_mac(mac.as_mut_ptr(), sys::esp_mac_type_t_ESP_MAC_IEEE802154) };
    let hex = mac.iter().map(|b| format!("{b:02x}")).collect::<String>();
    println!("# board=seeed-xiao-esp32c6 chip=esp32c6 cpu_mhz={mhz} ieee802154_mac={hex}");
    println!(
        "# idf={} build=release opt-level=3",
        env!("ESP_IDF_VERSION")
    );
    println!("# transport=thread");
    println!("# rng_note=esp_fill_random in both phases, 802.15.4 enabled only after successful radio startup");
    bench::run(|| {
        let p = esp_idf_svc::hal::peripherals::Peripherals::take().map_err(|e| e.to_string())?;
        thread::bring_up(p.modem, false, std::time::Duration::from_secs(120))
    })
}
