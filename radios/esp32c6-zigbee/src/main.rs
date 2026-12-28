use esp_idf_svc::sys;
use lora_link::{Link, LinkConfig, Radio};
use std::{io, time::Duration};

#[cfg(any(
    all(feature = "gateway", feature = "device"),
    not(any(feature = "gateway", feature = "device"))
))]
compile_error!("select exactly one role");

include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

extern "C" {
    fn zk_zb_start(coordinator: bool, key: *const u8);
    fn zk_zb_send(data: *const u8, len: usize) -> i32;
    fn zk_zb_recv(data: *mut u8, capacity: usize, ms: u32) -> usize;
}

struct Zigbee;

impl Radio for Zigbee {
    fn max_frame(&self) -> usize {
        64
    }

    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        let status = unsafe { zk_zb_send(frame.as_ptr(), frame.len()) };
        if status != 0 {
            return Err(io::Error::other(format!("APS request failed ({status})")));
        }
        Ok(())
    }

    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let mut data = vec![0; self.max_frame()];
        let ms = timeout.as_millis().clamp(1, u32::MAX as u128) as u32;
        let len = unsafe { zk_zb_recv(data.as_mut_ptr(), data.len(), ms) };
        data.truncate(len);
        Ok((len != 0).then_some(data))
    }
}

// APS indicates LQI only. Preserve the bridge's numeric fields.
impl radio_login::Quality for Zigbee {
    fn rssi_dbm(&self) -> i16 {
        0
    }
    fn snr_db(&self) -> i8 {
        0
    }
}

fn main() {
    sys::link_patches();
    let key: &[u8; 16] = include_bytes!(concat!(env!("OUT_DIR"), "/network.bin"));
    unsafe {
        sys::bootloader_random_enable();
        zk_zb_start(cfg!(feature = "gateway"), key.as_ptr());
    }
    let radio = Zigbee;
    let cfg = LinkConfig {
        ack_timeout: Duration::from_millis(200),
        max_retries: 12,
    };
    let mut link = Link::new(radio, cfg);
    #[cfg(feature = "gateway")]
    radio_login::gateway::run(&mut link);
    #[cfg(not(feature = "gateway"))]
    {
        let c = radio_login::device::Campaign {
            name: CAMPAIGN,
            gateway: GATEWAY,
            runs: RUNS,
            warmup: WARMUP,
            cred_i: CRED_I,
            i_key: I_KEY,
            cred_r: CRED_R,
            dev_secret: DEV_SECRET,
            owner_pub: OWNER_PUB,
        };
        radio_login::device::run(&mut link, &c, "zigbee APS ch15 (esp32-c6)");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}
