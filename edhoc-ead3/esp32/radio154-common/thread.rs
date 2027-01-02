//! Rust side of radio154-common/thread_glue (Thread network shared by node and device).
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::modem::ThreadModemPeripheral;
use esp_idf_svc::io::vfs::MountedEventfs;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::thread::{Host, ThreadDriver};
use std::time::{Duration, Instant};

pub const CHANNEL: u8 = 25; // 2475 MHz, above Wi-Fi channel 11 (the lab Wi-Fi is on channel 6)
pub const PANID: u16 = 0x5a4b;
pub const ML_PREFIX: [u8; 8] = [0xfd, 0x5a, 0x4b, 0x00, 0x00, 0x15, 0x00, 0x00];
pub const NODE_PORT: u16 = 49100;
pub const DEVICE_PORT: u16 = 49101;
pub const DESC: &str = "thread 802.15.4 ch25 (2475MHz) pan=0x5a4b mesh_local=fd5a:4b00:15::/64 udp node:49100 device:49101 \
openthread(esp-idf v5.5.5) native radio, link security on, mac ack+retries (OT defaults)";

extern "C" {
    pub fn zk_xiao_c6_onboard_antenna();
    pub fn zk_thread_up(leader: i32, channel: u8, panid: u16, ext_panid: *const u8, key: *const u8, ml_prefix: *const u8) -> i32;
    pub fn zk_thread_role() -> i32;
    pub fn zk_thread_rloc16() -> u16;
    pub fn zk_thread_parent_rloc16() -> u16;
    pub fn zk_thread_ml_eid(out16: *mut u8);
    pub fn zk_udp_open(port: u16) -> i32;
    pub fn zk_udp_send(peer16: *const u8, port: u16, data: *const u8, len: u16) -> i32;
    pub fn zk_udp_recv(data: *mut u8, cap: u16, ms: u32, rssi: *mut i8, lqi: *mut u8, peer16: *mut u8, port: *mut u16) -> i32;
    pub fn zk_udp_dropped() -> u32;
    pub fn zk_mac_counters(tx_total: *mut u32, tx_retry: *mut u32, tx_err: *mut u32, rx_total: *mut u32);
}

pub struct Dgram {
    pub data: Vec<u8>,
    pub rssi: i8,
    pub lqi: u8,
    pub peer: [u8; 16],
    pub port: u16,
}

pub fn recv(ms: u32) -> Option<Dgram> {
    let mut buf = vec![0u8; 1100];
    let (mut rssi, mut lqi, mut peer, mut port) = (0i8, 0u8, [0u8; 16], 0u16);
    let n = unsafe { zk_udp_recv(buf.as_mut_ptr(), buf.len() as u16, ms, &mut rssi, &mut lqi, peer.as_mut_ptr(), &mut port) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(Dgram { data: buf, rssi, lqi, peer, port })
}

pub fn send(peer: &[u8; 16], port: u16, data: &[u8]) -> i32 {
    unsafe { zk_udp_send(peer.as_ptr(), port, data.as_ptr(), data.len() as u16) }
}

/// (tx frames, tx retries, tx errors, rx frames) from the OpenThread MAC counters.
pub fn mac_counters() -> [u32; 4] {
    let mut c = [0u32; 4];
    unsafe {
        let [a, b, d, e] = &mut c;
        zk_mac_counters(a, b, d, e)
    };
    c
}

pub fn role_name(r: i32) -> &'static str {
    ["disabled", "detached", "child", "router", "leader"].get(r as usize).copied().unwrap_or("unknown")
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Starts OpenThread (ThreadDriver, no lwIP netif), forms (leader) or joins (child) the network.
pub fn bring_up<'d, M: ThreadModemPeripheral + 'd>(
    modem: M,
    leader: bool,
    timeout: Duration,
) -> Result<(ThreadDriver<'d, Host>, i32, u64), String> {
    let key: &[u8; 16] = include_bytes!(concat!(env!("OUT_DIR"), "/thread_key.bin"));
    let ext: &[u8; 8] = include_bytes!(concat!(env!("OUT_DIR"), "/thread_ext_panid.bin"));
    unsafe { zk_xiao_c6_onboard_antenna() };
    let t = Instant::now();
    let mut drv = ThreadDriver::new(
        modem,
        EspSystemEventLoop::take().map_err(|e| e.to_string())?,
        EspDefaultNvsPartition::take().map_err(|e| e.to_string())?,
        MountedEventfs::mount(4).map_err(|e| e.to_string())?.into(),
    )
    .map_err(|e| format!("ThreadDriver::new {e}"))?;
    drv.start().map_err(|e| format!("start {e}"))?;
    let err = unsafe { zk_thread_up(leader as i32, CHANNEL, PANID, ext.as_ptr(), key.as_ptr(), ML_PREFIX.as_ptr()) };
    if err != 0 {
        return Err(format!("zk_thread_up error {err}"));
    }
    loop {
        let r = unsafe { zk_thread_role() };
        if (leader && r == 4) || (!leader && (r == 2 || r == 3)) {
            let err = unsafe { zk_udp_open(if leader { NODE_PORT } else { DEVICE_PORT }) };
            if err != 0 {
                return Err(format!("udp open error {err}"));
            }
            return Ok((drv, r, t.elapsed().as_millis() as u64));
        }
        if t.elapsed() > timeout {
            return Err(format!("timeout waiting for role (now {})", role_name(r)));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Leader anycast locator (mesh-local prefix + 0000:00ff:fe00:fc00): always the current leader.
pub fn leader_aloc() -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..8].copy_from_slice(&ML_PREFIX);
    a[8..].copy_from_slice(&[0, 0, 0, 0xff, 0xfe, 0, 0xfc, 0]);
    a
}
