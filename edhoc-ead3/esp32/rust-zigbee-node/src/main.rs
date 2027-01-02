//! Zigbee node on the gateway side (xiao-c6-d, on the gateway host's USB): forms the Zigbee network as
//! coordinator/trust center and relays APS frames between the device (esp32/rust-login-zigbee, a router) and
//! scripts/zigbee_bridge.py. It knows nothing about EDHOC. Serial framing: radio154-common/usb.rs, plus
//!   host 'C' -> node 'C': aps_tx_requests, aps_tx_failures, rx_frames, rx_dropped (u32 BE each)
//!   node 'P': rssi (i8; 127 = not reported by the Zigbee API), lqi (u8), frame
//!   node 'D': status (u8; 0 = APSDE-DATA.confirm success), request->confirm us (u32 BE)
#[path = "../../radio154-common/usb.rs"]
mod usb;
#[path = "../../radio154-common/zigbee.rs"]
mod zigbee;

use esp_idf_svc::sys;
use std::time::{Duration, Instant};

fn main() {
    sys::link_patches();
    usb::install();
    let mut mac = [0u8; 8];
    unsafe { sys::esp_read_mac(mac.as_mut_ptr(), sys::esp_mac_type_t_ESP_MAC_IEEE802154) };
    let t = Instant::now();
    let st = zigbee::start(true);
    let ms = t.elapsed().as_millis();
    let hello = || {
        format!(
            "node=zigbee-coordinator ieee802154_mac={} state={st} {} up_ms={ms} radio={}",
            mac.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            zigbee::net_info(),
            zigbee::DESC.replace(' ', ",")
        )
    };
    if st != 1 {
        loop {
            usb::send_frame(b'E', format!("zigbee up failed: {}", hello()).as_bytes());
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    usb::send_frame(b'H', hello().as_bytes());
    let mut reader = usb::Reader::new();
    loop {
        while let Some(f) = zigbee::recv(0) {
            let mut p = Vec::with_capacity(2 + f.data.len());
            p.push(127u8);
            p.push(f.lqi);
            p.extend_from_slice(&f.data);
            usb::send_frame(b'P', &p);
        }
        for (t, payload) in reader.poll(1) {
            match t {
                b'H' => usb::send_frame(b'H', hello().as_bytes()),
                b'C' => {
                    let mut f = Vec::new();
                    for v in zigbee::counters() {
                        f.extend_from_slice(&v.to_be_bytes());
                    }
                    usb::send_frame(b'C', &f);
                }
                b'T' => {
                    let (st, us) = zigbee::send(&payload);
                    let mut f = vec![st as u8];
                    f.extend_from_slice(&us.to_be_bytes());
                    usb::send_frame(b'D', &f);
                }
                _ => usb::send_frame(b'E', format!("unknown frame type {t}").as_bytes()),
            }
        }
    }
}
