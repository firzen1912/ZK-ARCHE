//! Two-board Thread network with a USB application gateway.
mod startup;
use esp_idf_svc::{
    eventloop::EspSystemEventLoop,
    hal::peripherals::Peripherals,
    io::vfs::MountedEventfs,
    nvs::EspDefaultNvsPartition,
    sys,
    thread::{EspThread, Role},
};
use std::{
    net::{Ipv6Addr, SocketAddr},
    thread::sleep,
    time::{Duration, Instant},
};

#[cfg(feature = "device")]
mod device;
#[cfg(feature = "gateway")]
mod gateway;
#[cfg(any(
    all(feature = "device", feature = "gateway"),
    not(any(feature = "device", feature = "gateway"))
))]
compile_error!("select exactly one of device or gateway");

const ADDRESS: Ipv6Addr = Ipv6Addr::new(0xfd5a, 0x4b00, 0x15, 0, 0, 0, 0, 1);
const ENDPOINT: SocketAddr = SocketAddr::new(std::net::IpAddr::V6(ADDRESS), 5691);
const TIMEOUT: Duration = Duration::from_secs(30);

// MeshCoP active dataset TLVs, in network byte order. Both peers are pre-provisioned.
fn dataset() -> Vec<u8> {
    let mut data = Vec::new();
    let mut tlv = |kind, value: &[u8]| {
        data.extend([kind, value.len() as u8]);
        data.extend_from_slice(value);
    };
    tlv(14, &[0, 0, 0, 0, 0, 1, 0, 0]); // Active timestamp
    tlv(0, &[0, 0, 15]); // Channel page 0
    tlv(53, &[0, 4, 0, 0, 0x80, 0]); // Channel mask
    tlv(1, &[0x5a, 0x4b]);
    tlv(2, include_bytes!(concat!(env!("OUT_DIR"), "/ext_pan.bin")));
    tlv(3, b"ZK-ARCHE");
    tlv(5, include_bytes!(concat!(env!("OUT_DIR"), "/network.bin")));
    tlv(7, &ADDRESS.octets()[..8]);
    tlv(12, &[0x02, 0xa0, 0xf7, 0xf8]); // Security policy, 672-hour rotation
    data
}

fn startup_failed(reason: &str) -> ! {
    println!("# FAILED Thread startup {reason}");
    loop {
        sleep(Duration::from_secs(60));
    }
}

fn main() {
    sys::link_patches();
    let gateway = cfg!(feature = "gateway");
    let mut thread = EspThread::new(
        Peripherals::take().unwrap().modem,
        EspSystemEventLoop::take().unwrap(),
        EspDefaultNvsPartition::take().unwrap(),
        MountedEventfs::mount(4).unwrap().into(),
    )
    .unwrap();
    thread.set_tod(&dataset()).expect("active dataset");
    // Only the gateway can form a partition. Keep the child's receiver awake.
    thread.set_link_mode(true, gateway, gateway).unwrap();
    thread.start().unwrap();
    thread.enable_ipv6(true).unwrap();
    thread.enable_thread(true).unwrap();
    let target = if gateway { Role::Leader } else { Role::Child };
    println!("# Thread ch15 waiting for {target:?}");
    let deadline = Instant::now() + Duration::from_secs(120);
    startup::wait_for(deadline, Duration::from_millis(500), || {
        let role = thread.role().unwrap_or_else(|e| startup_failed(&format!("role query {e}")));
        (role == target).then_some(())
    })
    .unwrap_or_else(|| startup_failed(&format!("timeout waiting for {target:?}")));
    println!("# Thread {target:?} gateway={ENDPOINT}");
    #[cfg(feature = "gateway")]
    gateway::run(deadline);
    #[cfg(feature = "device")]
    {
        device::run();
        loop {
            sleep(Duration::from_secs(60));
        }
    }
}
