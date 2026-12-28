//! E3r on the ESP32-S3: complete ZK-ARCHE logins over Wi-Fi HaLow (Morse Micro module over SPI) against
//! `zkead serve` (docs/radio-comparison.md). The Morse driver brings up its own lwIP interface; the login loop is the
//! same TCP code as the Wi-Fi firmware.
//! Each login: TCP connect, then EDHOC message_1..message_4 through `zk_ead3::flow::run_initiator`
//! (owner-signed policy checked in EAD_2, role proof sent in EAD_3), or plain EDHOC when the
//! campaign has no role secret. Prints raw CSV rows only (one per measured login, the columns of
//! `zkead connect` plus e2e_us and rssi_dbm) and `#`-prefixed machine details, then `# DONE`.
//! Nothing is averaged here. Campaign inputs are baked in by build.rs.

use curve25519_dalek::scalar::Scalar;
use esp_idf_svc::ping::{self, EspPing};
use esp_idf_svc::sys;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use zk_ead3::flow::{run_initiator, Framed, InitiatorConfig, RoleClaim, VersionStore, DEFAULT_K_MIN};
use zk_ead3::owner::OwnerPublic;
use zk_ead3::role_proof::{self, RoleSecret};

include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

fn rssi() -> String {
    let r = unsafe { sys::halow::zk_halow_rssi() };
    if r == i32::MIN { String::new() } else { r.to_string() }
}

fn mem_report(tag: &str) {
    let min_free = unsafe { sys::esp_get_minimum_free_heap_size() };
    let free = unsafe { sys::esp_get_free_heap_size() };
    let int_min = unsafe { sys::heap_caps_get_minimum_free_size(sys::MALLOC_CAP_INTERNAL) };
    let int_free = unsafe { sys::heap_caps_get_free_size(sys::MALLOC_CAP_INTERNAL) };
    let int_total = unsafe { sys::heap_caps_get_total_size(sys::MALLOC_CAP_INTERNAL) };
    let all_total = unsafe { sys::heap_caps_get_total_size(sys::MALLOC_CAP_DEFAULT) };
    // ESP-IDF's FreeRTOS reports the stack high-water mark in bytes (StackType_t is 1 byte).
    let stack_unused = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    let name = unsafe { std::ffi::CStr::from_ptr(sys::pcTaskGetName(std::ptr::null_mut())) };
    println!(
        "# mem_{tag} heap_total_bytes={all_total} heap_free_bytes={free} heap_min_free_bytes={min_free} \
         internal_total_bytes={int_total} internal_free_bytes={int_free} internal_min_free_bytes={int_min} \
         task={} main_stack_configured_bytes={} main_stack_unused_bytes={stack_unused}",
        name.to_string_lossy(),
        sys::CONFIG_ESP_MAIN_TASK_STACK_SIZE
    );
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = unsafe { sys::esp_psram_get_size() };
    let mode = if DEV_SECRET.is_some() { "edhoc+policy+role" } else { "edhoc" };
    println!("# board=seeed-xiao-esp32s3-plus chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram}");
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    println!("# campaign={CAMPAIGN} mode={mode} gateway={GATEWAY} warmup={WARMUP} runs={RUNS}");
    println!("# transport=wifi-halow-sta (Morse Micro mmipal lwIP netif, country US) tcp framed(2-byte length)");
    // The ESP32's own radio is off in this build, so the bootloader entropy source is enabled for a true RNG.
    unsafe { sys::halow::zk_halow_rng_enable() };
    println!("# rng_note=bootloader_random_enable (2.4 GHz radio off; SAR ADC entropy source on)");
    println!("# version_store=in_ram_for_campaign (not persisted to flash)");
    println!("# timer=std::time::Instant (esp_timer, microsecond resolution)");
    mem_report("boot");

    let t = Instant::now();
    if unsafe { sys::halow::zk_halow_start() } != 0 {
        println!("# FAILED halow start");
        println!("# DONE");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    println!("# halow_up_ms={} rssi_dbm={}", t.elapsed().as_millis(), rssi());

    // Ping the gateway (10 echo requests), as the other campaigns record ping before starting.
    let gw: SocketAddr = GATEWAY.parse().expect("gateway address");
    let gw_ip = match gw {
        SocketAddr::V4(a) => *a.ip(),
        _ => panic!("IPv4 gateway expected"),
    };
    let mut rtts: Vec<u128> = Vec::new();
    let conf = ping::Configuration { count: 10, interval: Duration::from_millis(200), ..Default::default() };
    match EspPing::default().ping_details(gw_ip, &conf, |_s, r| {
        if let ping::Reply::Success(info) = r {
            rtts.push(info.elapsed_time.as_micros());
        }
    }) {
        Ok(s) => println!(
            "# ping_from_device to={gw_ip} transmitted={} received={} rtt_us={}",
            s.transmitted,
            s.received,
            rtts.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(";")
        ),
        Err(e) => println!("# ping_from_device failed: {e}"),
    }

    let role = DEV_SECRET.map(|data| {
        let role = u64::from_be_bytes(data[..8].try_into().unwrap());
        let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(data[8..].try_into().unwrap()))
            .expect("secret blind not canonical");
        RoleClaim {
            secret: RoleSecret { role, blind },
            commitment: role_proof::commit(role, &blind),
            owner: OwnerPublic::from_bytes(OWNER_PUB.expect("owner.pub")).expect("owner public key"),
            k_min: DEFAULT_K_MIN,
        }
    });
    let cfg = InitiatorConfig { i: I_KEY, cred_i: CRED_I.to_vec(), cred_r: Some(CRED_R.to_vec()), role };
    let mut versions = VersionStore::default();

    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us,e2e_us,rssi_dbm");
    let mut failures = 0usize;
    for run in 0..(WARMUP + RUNS) {
        let t = Instant::now();
        // The gateway may still be starting for the first login: retry the TCP connect for 120 s.
        let stream = loop {
            match TcpStream::connect_timeout(&gw, Duration::from_secs(5)) {
                Ok(s) => break Ok(s),
                Err(e) if run == 0 && t.elapsed() < Duration::from_secs(120) => {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(500));
                }
                Err(e) => break Err(e),
            }
        };
        let measured = run >= WARMUP;
        let r = run.wrapping_sub(WARMUP);
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                failures += 1;
                if measured {
                    println!("client,{r},{mode},,0,\"connect: {e}\",,,,,,,,,,,,{}", rssi());
                }
                continue;
            }
        };
        let t_conn = Instant::now();
        let connect_us = t_conn.duration_since(t).as_micros();
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut ch = Framed(stream);
        let res = run_initiator(&mut ch, &cfg, &mut versions);
        let e2e_us = t.elapsed().as_micros();
        drop(ch);
        match res {
            Ok(rep) if measured => println!(
                "client,{r},{mode},{},1,,{},{},{},{},{},{},{},{},{},{connect_us},{e2e_us},{}",
                rep.n_roles,
                rep.msg_len[0],
                rep.msg_len[1],
                rep.msg_len[2],
                rep.msg_len[3],
                rep.ead2_len,
                rep.ead3_len,
                rep.policy_check.as_micros(),
                rep.prove.as_micros(),
                rep.total.as_micros(),
                rssi()
            ),
            Ok(_) => {}
            Err(e) => {
                failures += 1;
                if measured {
                    println!("client,{r},{mode},,0,\"{e}\",,,,,,,,,,{connect_us},{e2e_us},{}", rssi());
                }
            }
        }
    }
    println!("# failures_including_warmup={failures}");
    mem_report("end");
    println!("# DONE");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}
