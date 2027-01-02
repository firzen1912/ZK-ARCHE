//! Binary USB-Serial-JTAG framing between a gateway-side 802.15.4 node and scripts/radio154_bridge.py
//! (same frame layout as esp32/rust-lora-bridge):
//!   0xA5 0x5A, type (1 ASCII byte), length (2 bytes big-endian), payload
//! Host -> node: 'H' hello; 'T' payload = one packet to send to the device.
//! Node -> host: 'H' text; 'P' rssi (i8), lqi (u8), packet bytes; 'D' status (u8, 0 = ok), tx_us (u32 BE);
//!               'E' text.
use esp_idf_svc::sys;

pub fn install() {
    unsafe {
        sys::esp_log_level_set(c"*".as_ptr(), sys::esp_log_level_t_ESP_LOG_NONE);
        let mut cfg = sys::usb_serial_jtag_driver_config_t { tx_buffer_size: 4096, rx_buffer_size: 4096 };
        sys::esp!(sys::usb_serial_jtag_driver_install(&mut cfg)).expect("usb serial driver");
    }
}

pub fn send_frame(t: u8, payload: &[u8]) {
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

/// Reads host bytes (waits at most `ticks`) and returns complete frames (type, payload).
pub struct Reader {
    buf: Vec<u8>,
}

impl Reader {
    pub fn new() -> Self {
        Reader { buf: Vec::new() }
    }

    pub fn poll(&mut self, ticks: u32) -> Vec<(u8, Vec<u8>)> {
        let mut chunk = [0u8; 512];
        let n = unsafe { sys::usb_serial_jtag_read_bytes(chunk.as_mut_ptr() as *mut _, chunk.len() as u32, ticks) };
        if n > 0 {
            self.buf.extend_from_slice(&chunk[..n as usize]);
        }
        let mut out = Vec::new();
        loop {
            match self.buf.windows(2).position(|w| w == [0xA5, 0x5A]) {
                Some(0) => {}
                Some(i) => {
                    self.buf.drain(..i);
                }
                None => {
                    let keep = if self.buf.last() == Some(&0xA5) { 1 } else { 0 };
                    self.buf.drain(..self.buf.len() - keep);
                    break;
                }
            }
            if self.buf.len() < 5 {
                break;
            }
            let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
            if self.buf.len() < 5 + len {
                break;
            }
            let t = self.buf[2];
            out.push((t, self.buf[5..5 + len].to_vec()));
            self.buf.drain(..5 + len);
        }
        out
    }
}
