//! Rust side of radio154-common/zigbee_glue (Zigbee network shared by node and device).
pub const CHANNEL: u8 = 20; // 2450 MHz: between Wi-Fi channel 6 (lab AP) and channel 11; Thread uses 25
/// Largest application packet per APS frame (header incl.); 64 keeps every frame within one 802.15.4 frame.
pub const MAX_PACKET: usize = 64;
pub const DESC: &str = "zigbee 3.0 (esp-zigbee-lib/zboss 1.6.9, esp-idf v5.5.5) 802.15.4 ch20 (2450MHz) node=coordinator device=router \
aps unicast ep10 profile 0x0104 cluster 0xfc01, nwk-key security, no aps ack/fragmentation (mac ack+retries), radius 1, max 64 B per frame";

extern "C" {
    pub fn zk_xiao_c6_onboard_antenna();
    pub fn zk_zb_start(gateway: bool, key: *const u8, ch: u8) -> i32;
    pub fn zk_zb_send(data: *const u8, len: u32, us: *mut u32) -> i32;
    pub fn zk_zb_recv(data: *mut u8, cap: u32, ms: u32, lqi: *mut u8, src: *mut u16) -> i32;
    pub fn zk_zb_counters(out4: *mut u32);
    pub fn zk_zb_short_addr() -> u16;
    pub fn zk_zb_pan_id() -> u16;
    pub fn zk_zb_channel() -> u8;
    pub fn zk_zb_ext_pan(out8: *mut u8);
}

pub struct Frame {
    pub data: Vec<u8>,
    pub lqi: u8,
    pub src: u16,
}

pub fn recv(ms: u32) -> Option<Frame> {
    let mut buf = vec![0u8; 128];
    let (mut lqi, mut src) = (0u8, 0u16);
    let n = unsafe { zk_zb_recv(buf.as_mut_ptr(), buf.len() as u32, ms, &mut lqi, &mut src) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(Frame { data: buf, lqi, src })
}

/// (status, request->confirm us)
pub fn send(data: &[u8]) -> (i32, u32) {
    let mut us = 0u32;
    let st = unsafe { zk_zb_send(data.as_ptr(), data.len() as u32, &mut us) };
    (st, us)
}

/// (aps tx requests, tx failures, rx frames, rx dropped)
pub fn counters() -> [u32; 4] {
    let mut c = [0u32; 4];
    unsafe { zk_zb_counters(c.as_mut_ptr()) };
    c
}

pub fn start(gateway: bool) -> i32 {
    let key: &[u8; 16] = include_bytes!(concat!(env!("OUT_DIR"), "/zigbee_key.bin"));
    unsafe {
        zk_xiao_c6_onboard_antenna();
        zk_zb_start(gateway, key.as_ptr(), CHANNEL)
    }
}

pub fn net_info() -> String {
    let mut ext = [0u8; 8];
    unsafe { zk_zb_ext_pan(ext.as_mut_ptr()) };
    format!(
        "short_addr=0x{:04x} pan=0x{:04x} channel={} ext_pan={}",
        unsafe { zk_zb_short_addr() },
        unsafe { zk_zb_pan_id() },
        unsafe { zk_zb_channel() },
        ext.iter().rev().map(|b| format!("{b:02x}")).collect::<String>()
    )
}
