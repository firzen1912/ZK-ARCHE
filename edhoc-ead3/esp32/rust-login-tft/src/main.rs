//! E3 on the ESP32-S3: complete ZK-ARCHE logins over Wi-Fi against `zkead serve`.
//! Each login: TCP connect, then EDHOC message_1..message_4 through `zk_ead3::flow::run_initiator`
//! (owner-signed policy checked in EAD_2, role proof sent in EAD_3), or plain EDHOC when the
//! campaign has no role secret. Prints raw CSV rows only (one per measured login, the columns of
//! `zkead connect` plus e2e_us and rssi_dbm) and `#`-prefixed machine details, then `# DONE`.
//! Nothing is averaged here. Campaign inputs are baked in by build.rs.

mod screen;

use curve25519_dalek::scalar::Scalar;
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::ping::{self, EspPing};
use esp_idf_svc::sys;
use esp_idf_svc::wifi::{AuthMethod, BlockingWifi, ClientConfiguration, Configuration, EspWifi};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use zk_ead3::flow::{run_initiator, Framed, InitiatorConfig, RoleClaim, VersionStore, DEFAULT_K_MIN};
use zk_ead3::owner::OwnerPublic;
use zk_ead3::role_proof::{self, RoleSecret};

include!(concat!(env!("OUT_DIR"), "/wifi_config.rs"));
include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

/// Set once the Wi-Fi station is up: esp_wifi_sta_get_rssi dereferences driver state and crashes before that
/// (the first screen draw happens before Wi-Fi starts).
static WIFI_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn rssi() -> String {
    if !WIFI_UP.load(std::sync::atomic::Ordering::Acquire) {
        return String::new();
    }
    let mut r: i32 = 0;
    if unsafe { sys::esp_wifi_sta_get_rssi(&mut r) } == sys::ESP_OK {
        r.to_string()
    } else {
        String::new()
    }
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
    println!("# board=adafruit-esp32s3-reverse-tft-feather chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram}");
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    println!("# campaign={CAMPAIGN} mode={mode} gateway={GATEWAY} warmup={WARMUP} runs={RUNS}");
    println!("# transport=wifi-sta tcp framed(2-byte length) power_save=off");
    // With the Wi-Fi radio on, ESP-IDF documents the hardware RNG as a true random number generator.
    println!("# rng_note=radio_on_hw_rng_is_true_rng (esp_fill_random with Wi-Fi enabled)");
    println!("# version_store=in_ram_for_campaign (not persisted to flash)");
    println!("# timer=std::time::Instant (esp_timer, microsecond resolution)");
    mem_report("boot");

    let peripherals = Peripherals::take().expect("peripherals");
    let mut buffer = [0u8; 1024];
    let mut screen = screen::Screen::new(peripherals.spi2, peripherals.pins, &mut buffer)
        .map_err(|e| println!("# TFT init failed: {e}"))
        .ok();
    if let Some(ui) = &mut screen {
        ui.show("CONNECTING");
    }
    let sysloop = EspSystemEventLoop::take().expect("event loop");
    let nvs = EspDefaultNvsPartition::take().ok();
    let mut wifi = BlockingWifi::wrap(
        EspWifi::new(peripherals.modem, sysloop.clone(), nvs).expect("wifi driver"),
        sysloop,
    )
    .expect("wifi wrap");
    let mut ssid = heapless::String::<32>::new();
    ssid.push_str(WIFI_SSID).expect("ssid length");
    let mut password = heapless::String::<64>::new();
    password.push_str(WIFI_PASS).expect("password length");
    let auth_method = if WIFI_PASS.is_empty() { AuthMethod::None } else { AuthMethod::WPA2Personal };
    wifi.set_configuration(&Configuration::Client(ClientConfiguration {
        ssid,
        password,
        auth_method,
        ..Default::default()
    }))
    .expect("wifi config");
    wifi.start().expect("wifi start");
    // Diagnostic: what the radio can see. Prints only channel, signal and security of networks whose name
    // matches the configured one (never the name or password).
    match wifi.scan() {
        Ok(aps) => {
            println!("# wifi_scan visible_networks={}", aps.len());
            for ap in aps.iter().filter(|a| a.ssid.as_str() == WIFI_SSID) {
                println!(
                    "# wifi_scan match channel={} rssi_dbm={} auth={:?}",
                    ap.channel, ap.signal_strength, ap.auth_method
                );
            }
            if !aps.iter().any(|a| a.ssid.as_str() == WIFI_SSID) {
                println!("# wifi_scan match none (configured network not seen on 2.4 GHz)");
            }
        }
        Err(e) => println!("# wifi_scan failed err={e}"),
    }
    let t = Instant::now();
    let mut attempt = 0;
    loop {
        attempt += 1;
        match wifi.connect() {
            Ok(()) => break,
            Err(e) if attempt < 10 => {
                println!("# wifi_connect_retry attempt={attempt} err={e}");
                std::thread::sleep(Duration::from_secs(2));
            }
            Err(e) => {
                println!("# FAILED wifi connect after {attempt} attempts: {e}");
                if let Some(ui) = &mut screen {
                    ui.show("FAILED");
                }
                println!("# DONE");
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        }
    }
    wifi.wait_netif_up().expect("netif up");
    WIFI_UP.store(true, std::sync::atomic::Ordering::Release);
    unsafe { sys::esp_wifi_set_ps(sys::wifi_ps_type_t_WIFI_PS_NONE) };
    let ip = wifi.wifi().sta_netif().get_ip_info().expect("ip info");
    let ap = wifi.wifi().get_ap_info().ok();
    println!(
        "# wifi_up_ms={} attempts={attempt} ip={} channel={} rssi_dbm={} auth={:?}",
        t.elapsed().as_millis(),
        ip.ip,
        ap.as_ref().map(|a| a.channel).unwrap_or(0),
        rssi(),
        ap.as_ref().and_then(|a| a.auth_method)
    );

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
        // Keep all SPI work outside the measured TCP + EDHOC interval.
        if let Some(ui) = &mut screen {
            // Keep the last result visible between attempts, including TCP failures.
            if run > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            ui.show("PROVING");
        }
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
                if let Some(ui) = &mut screen {
                    ui.finish(None);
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
        match &res {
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
        if let Some(ui) = &mut screen {
            ui.finish(res.as_ref().ok());
        }
    }
    println!("# failures_including_warmup={failures}");
    mem_report("end");
    println!("# DONE");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}
