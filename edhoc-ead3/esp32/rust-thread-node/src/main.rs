//! Thread node on the gateway side (xiao-c6-b, plugged into the gateway host over USB): forms the Thread
//! network as leader and relays UDP datagrams between the device (esp32/rust-login-thread) and
//! scripts/radio154_bridge.py. It knows nothing about EDHOC. Serial framing: radio154-common/usb.rs, plus
//!   host 'C' -> node 'C': MAC counters (tx_total, tx_retry, tx_err, rx_total, udp_dropped; u32 BE each)
//!   node 'P' payload: rssi (i8, dBm, averaged over the datagram's 6LoWPAN fragments), lqi (u8), datagram
//!   node 'D' payload: status (u8, 0 = ok = handed to OpenThread), enqueue_us (u32 BE)
//! Replies go to the address/port of the last datagram received (the device speaks first: message_1).
#[path = "../../radio154-common/thread.rs"]
mod thread;
#[path = "../../radio154-common/usb.rs"]
mod usb;

use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::sys;
use std::time::{Duration, Instant};

fn main() {
    sys::link_patches();
    usb::install();
    let mut mac = [0u8; 8];
    unsafe { sys::esp_read_mac(mac.as_mut_ptr(), sys::esp_mac_type_t_ESP_MAC_IEEE802154) };
    let p = Peripherals::take().expect("peripherals");
    let (_drv, role, ms) = match thread::bring_up(p.modem, true, Duration::from_secs(60)) {
        Ok(x) => x,
        Err(e) => loop {
            usb::send_frame(b'E', format!("thread up failed: {e}").as_bytes());
            std::thread::sleep(Duration::from_secs(2));
        },
    };
    let mut eid = [0u8; 16];
    unsafe { thread::zk_thread_ml_eid(eid.as_mut_ptr()) };
    let hello = |role: i32| {
        format!(
            "node=thread-leader ieee802154_mac={} role={} rloc16=0x{:04x} ml_eid={} up_ms={ms} radio={}",
            thread::hex(&mac),
            thread::role_name(role),
            unsafe { thread::zk_thread_rloc16() },
            thread::hex(&eid),
            thread::DESC.replace(' ', ",")
        )
    };
    usb::send_frame(b'H', hello(role).as_bytes());
    let mut reader = usb::Reader::new();
    let mut peer: Option<([u8; 16], u16)> = None;
    loop {
        while let Some(d) = thread::recv(0) {
            peer = Some((d.peer, d.port));
            let mut f = Vec::with_capacity(2 + d.data.len());
            f.push(d.rssi as u8);
            f.push(d.lqi);
            f.extend_from_slice(&d.data);
            usb::send_frame(b'P', &f);
        }
        for (t, payload) in reader.poll(1) {
            match t {
                b'H' => usb::send_frame(b'H', hello(unsafe { thread::zk_thread_role() }).as_bytes()),
                b'C' => {
                    let c = thread::mac_counters();
                    let mut f = Vec::new();
                    for v in c.iter().chain([unsafe { thread::zk_udp_dropped() }].iter()) {
                        f.extend_from_slice(&v.to_be_bytes());
                    }
                    usb::send_frame(b'C', &f);
                }
                b'T' => match peer {
                    None => usb::send_frame(b'E', b"tx: no device address yet"),
                    Some((addr, port)) => {
                        let t = Instant::now();
                        let st = thread::send(&addr, port, &payload);
                        let mut f = vec![st as u8];
                        f.extend_from_slice(&(t.elapsed().as_micros() as u32).to_be_bytes());
                        usb::send_frame(b'D', &f);
                    }
                },
                _ => usb::send_frame(b'E', format!("unknown frame type {t}").as_bytes()),
            }
        }
    }
}
