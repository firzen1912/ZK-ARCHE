//! LoRa <-> USB serial bridge for the LoRa login (gateway side). Runs on xiao-s3-a (XIAO ESP32-S3 Plus
//! with a header-stacked Wio-SX1262), plugged into the gateway host. It knows nothing about EDHOC:
//! it forwards every received LoRa packet to the host and transmits every packet the host sends.
//! scripts/lora_bridge.py is the host side.
//!
//! Serial framing (USB-Serial-JTAG, binary, both directions):
//!   0xA5 0x5A, type (1 ASCII byte), length (2 bytes big-endian), payload (length bytes)
//! Host -> bridge:
//!   'H' len 0          hello: bridge answers with an 'H' frame
//!   'T' len 1..255     transmit this LoRa packet; bridge answers 'D' (or 'E'), then listens again
//! Bridge -> host:
//!   'H' text           "mac=.. radio=.. status=.. device_errors=.. sync_word=.." (also sent once at boot)
//!   'P' rssi_x2 (i16 BE, packet RSSI in 0.5 dBm), snr_x4 (i8, SNR in 0.25 dB), then the LoRa packet bytes
//!   'D' tx_us (u32 BE): SetTx -> TxDone time of the packet just sent (1 ms polling)
//!   'B' irq (u16 BE): a packet failed its CRC/header check and was dropped
//!   'E' text: error
//! Bytes outside frames (ROM boot messages) are ignored by the host. ESP-IDF logging is switched
//! off after boot so nothing else is written to the port.

#[path = "../../lora-common/sx1262.rs"]
mod sx1262;

use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::sys;
use sx1262::{RxResult, Sx1262};

fn send_frame(t: u8, payload: &[u8]) {
    let mut f = Vec::with_capacity(5 + payload.len());
    f.extend_from_slice(&[0xA5, 0x5A, t]);
    f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    f.extend_from_slice(payload);
    let mut off = 0;
    while off < f.len() {
        let n = unsafe { sys::usb_serial_jtag_write_bytes(f[off..].as_ptr() as *const _, f.len() - off, 100) };
        if n <= 0 {
            return; // host not reading: drop the frame
        }
        off += n as usize;
    }
}

fn main() {
    sys::link_patches();
    unsafe {
        sys::esp_log_level_set(c"*".as_ptr(), sys::esp_log_level_t_ESP_LOG_NONE);
        let mut cfg = sys::usb_serial_jtag_driver_config_t { tx_buffer_size: 2048, rx_buffer_size: 2048 };
        sys::esp!(sys::usb_serial_jtag_driver_install(&mut cfg)).expect("usb serial driver");
    }
    let mut mac = [0u8; 6];
    unsafe { sys::esp_efuse_mac_get_default(mac.as_mut_ptr()) };
    let macs = mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");

    let p = Peripherals::take().expect("peripherals");
    let pins = p.pins;
    let mut r =
        Sx1262::new(p.spi2, pins.gpio7, pins.gpio9, pins.gpio8, pins.gpio5, pins.gpio3, pins.gpio4, pins.gpio2, pins.gpio6)
            .expect("spi init");
    let init = r.init();
    let hello = format!(
        "mac={macs} radio={} init={} status={:02x?} device_errors={:04x?} sync_word={:02x?}{:02x?}",
        sx1262::RADIO_DESC.replace(' ', ","),
        if init.is_ok() { "ok".to_string() } else { format!("{:?}", init.as_ref().err()) },
        r.get_status(),
        r.get_device_errors(),
        r.read_register(sx1262::REG_SYNC_WORD_MSB),
        r.read_register(sx1262::REG_SYNC_WORD_MSB + 1)
    );
    send_frame(b'H', hello.as_bytes());
    if let Err(e) = r.start_rx() {
        send_frame(b'E', format!("start_rx: {e}").as_bytes());
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match r.poll_rx() {
            Ok(RxResult::Packet(p)) => {
                let mut f = Vec::with_capacity(3 + p.data.len());
                f.extend_from_slice(&((p.rssi_dbm * 2.0) as i16).to_be_bytes());
                f.push((p.snr_db * 4.0) as i8 as u8);
                f.extend_from_slice(&p.data);
                send_frame(b'P', &f);
            }
            Ok(RxResult::Bad(irq)) => send_frame(b'B', &irq.to_be_bytes()),
            Ok(RxResult::None) => {}
            Err(e) => send_frame(b'E', format!("rx: {e}").as_bytes()),
        }
        // Waits at most one 1 ms tick for host bytes, which also paces the radio polling.
        let n = unsafe { sys::usb_serial_jtag_read_bytes(chunk.as_mut_ptr() as *mut _, chunk.len() as u32, 1) };
        if n > 0 {
            buf.extend_from_slice(&chunk[..n as usize]);
        }
        // Parse complete frames; resynchronise on the 0xA5 0x5A magic.
        loop {
            match buf.windows(2).position(|w| w == [0xA5, 0x5A]) {
                Some(0) => {}
                Some(i) => {
                    buf.drain(..i);
                }
                None => {
                    let keep = if buf.last() == Some(&0xA5) { 1 } else { 0 };
                    buf.drain(..buf.len() - keep);
                    break;
                }
            }
            if buf.len() < 5 {
                break;
            }
            let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if buf.len() < 5 + len {
                break;
            }
            let t = buf[2];
            let payload: Vec<u8> = buf[5..5 + len].to_vec();
            buf.drain(..5 + len);
            match t {
                b'H' => send_frame(b'H', hello.as_bytes()),
                b'T' => {
                    let res = r.transmit(&payload);
                    let rx = r.start_rx();
                    match (res, rx) {
                        (Ok(us), Ok(())) => send_frame(b'D', &(us as u32).to_be_bytes()),
                        (Err(e), _) => send_frame(b'E', format!("tx: {e}").as_bytes()),
                        (_, Err(e)) => send_frame(b'E', format!("start_rx: {e}").as_bytes()),
                    }
                }
                _ => send_frame(b'E', format!("unknown frame type {t}").as_bytes()),
            }
        }
    }
}
