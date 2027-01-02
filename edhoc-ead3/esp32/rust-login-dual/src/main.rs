//! "Same device, any network": ONE firmware on a XIAO ESP32-S3 Plus with a header-stacked Wio-SX1262,
//! ONE enrollment (one key, one role secret, one owner-signed record, one in-RAM version store), and
//! complete ZK-ARCHE logins over BOTH Wi-Fi (TCP to `zkead serve`, exactly as esp32/rust-login) and
//! LoRa (packets to esp32/rust-lora-bridge + scripts/lora_bridge.py, exactly as esp32/rust-login-lora,
//! with esp32/lora-common/frag.rs fragmentation) against the SAME gateway process.
//! Same login code for both: `zk_ead3::flow::run_initiator`; only the Channel differs.
//!
//! Schedule (config.txt schedule=): alternate = wifi, lora, wifi, lora, ...; block = all Wi-Fi logins,
//! then all LoRa logins. WARMUP and RUNS are per transport (warm-ups are each transport's first logins).
//!
//! CSV (one row per measured login): side,run,transport,mode,n_roles,ok,error,m1..m4,ead2,ead3,
//! policy_us,prove_us,total_us,connect_us,e2e_us,rssi_dbm,lora_tx_us. run counts per transport.
//! Wi-Fi: connect_us = TCP connect, rssi_dbm = AP RSSI. LoRa: connect_us empty, lora_tx_us = device
//! SetTx->TxDone time of message_1 + message_3, rssi_dbm = packet RSSI of the last packet received.
//! Per-LoRa-login details as `# lora run=` lines (as rust-login-lora).

#[path = "../../lora-common/sx1262.rs"]
mod sx1262;
#[path = "../../lora-common/frag.rs"]
mod frag;

use curve25519_dalek::scalar::Scalar;
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sys;
use esp_idf_svc::wifi::{AuthMethod, BlockingWifi, ClientConfiguration, Configuration, EspWifi};
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use sx1262::Sx1262;
use zk_ead3::flow::{run_initiator, Channel, Framed, InitiatorConfig, RoleClaim, VersionStore, DEFAULT_K_MIN};
use zk_ead3::owner::OwnerPublic;
use zk_ead3::role_proof::{self, RoleSecret};

include!(concat!(env!("OUT_DIR"), "/wifi_config.rs"));
include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

const RX_TIMEOUT: Duration = Duration::from_secs(10);

fn rssi() -> String {
    let mut r: i32 = 0;
    if unsafe { sys::esp_wifi_sta_get_rssi(&mut r) } == sys::ESP_OK {
        r.to_string()
    } else {
        String::new()
    }
}

#[derive(Default)]
struct Stats {
    tx_us: Vec<u64>,
    tx_frags: Vec<u32>,
    rx: Vec<(f32, f32)>,
    rx_frags: Vec<u32>,
    ignored: u32,
    bad_crc: u32,
}

struct LoraChannel<'a> {
    radio: &'a mut Sx1262,
    seq: u8,
    next_tx: u8,
    next_rx: u8,
    stats: Stats,
}

impl Channel for LoraChannel<'_> {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let pkts = frag::packets(self.next_tx, self.seq, msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut us = 0;
        for (k, p) in pkts.iter().enumerate() {
            if k > 0 {
                std::thread::sleep(Duration::from_millis(frag::FRAG_GAP_MS));
            }
            us += self.radio.transmit(p).map_err(|e| io::Error::other(e.to_string()))?;
        }
        self.stats.tx_us.push(us);
        self.stats.tx_frags.push(pkts.len() as u32);
        self.next_tx += 2;
        Ok(())
    }

    fn recv(&mut self) -> io::Result<Vec<u8>> {
        let t = Instant::now();
        let mut re = frag::Reassembly::new(self.next_rx, self.seq);
        loop {
            let left = RX_TIMEOUT.checked_sub(t.elapsed()).unwrap_or_default();
            let mut bad = 0;
            let p = self.radio.receive(left, &mut bad).map_err(|e| io::Error::other(e.to_string()))?;
            self.stats.bad_crc += bad;
            let Some(p) = p else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("lora rx timeout waiting for message_{} ({} fragments received)", self.next_rx, re.fragments),
                ));
            };
            match re.accept(&p.data) {
                frag::Accept::Done(msg) => {
                    self.stats.rx.push((p.rssi_dbm, p.snr_db));
                    self.stats.rx_frags.push(re.fragments);
                    self.next_rx += 2;
                    return Ok(msg);
                }
                frag::Accept::Partial => {}
                frag::Accept::Foreign => self.stats.ignored += 1,
            }
        }
    }
}

fn mem_report(tag: &str) {
    let min_free = unsafe { sys::esp_get_minimum_free_heap_size() };
    let free = unsafe { sys::esp_get_free_heap_size() };
    let int_min = unsafe { sys::heap_caps_get_minimum_free_size(sys::MALLOC_CAP_INTERNAL) };
    let stack_unused = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    println!(
        "# mem_{tag} heap_free_bytes={free} heap_min_free_bytes={min_free} internal_min_free_bytes={int_min} \
         main_stack_configured_bytes={} main_stack_unused_bytes={stack_unused}",
        sys::CONFIG_ESP_MAIN_TASK_STACK_SIZE
    );
}

fn idle() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = unsafe { sys::esp_psram_get_size() };
    let mode = if DEV_SECRET.is_some() { "edhoc+policy+role" } else { "edhoc" };
    let mut mac = [0u8; 6];
    unsafe { sys::esp_efuse_mac_get_default(mac.as_mut_ptr()) };
    let macs = mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    println!("# board=seeed-xiao-esp32s3-plus+wio-sx1262(header-stacked) chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram} mac={macs}");
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    println!("# campaign={CAMPAIGN} mode={mode} gateway_wifi={GATEWAY} warmup_per_transport={WARMUP} runs_per_transport={RUNS} schedule={SCHEDULE}");
    println!("# transports=wifi-sta(tcp framed, power_save=off) + lora(sf7 bw125 915MHz via bridge), one firmware");
    println!("# radio {}", sx1262::RADIO_DESC);
    println!("# lora_framing=[0xA0|msg_index, login_seq]+message if <=253 B, else fragments [0xB0|msg_index, login_seq, k<<4|n]+chunk ({} ms gap); no retransmission; rx_timeout_s=10", frag::FRAG_GAP_MS);
    // One identity for both transports: the same credential, the same role commitment.
    let commitment = DEV_SECRET.map(|d| {
        let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(d[8..].try_into().unwrap())).expect("blind");
        hex(role_proof::commit(u64::from_be_bytes(d[..8].try_into().unwrap()), &blind).compress().as_bytes())
    });
    println!(
        "# identity cred_i={} (public credential) role_commitment={}",
        hex(CRED_I),
        commitment.unwrap_or_default()
    );
    println!("# rng_note=radio_on_hw_rng_is_true_rng (esp_fill_random with Wi-Fi enabled)");
    println!("# version_store=in_ram_for_campaign, shared by both transports");
    mem_report("boot");

    let p = Peripherals::take().expect("peripherals");
    let pins = p.pins;
    let mut radio =
        Sx1262::new(p.spi2, pins.gpio7, pins.gpio9, pins.gpio8, pins.gpio5, pins.gpio3, pins.gpio4, pins.gpio2, pins.gpio6)
            .expect("spi init");
    if let Err(e) = radio.init() {
        println!("# FAILED radio init: {e}");
        println!("# DONE");
        idle();
    }
    println!("# radio_up status={:02x?} device_errors={:04x?}", radio.get_status(), radio.get_device_errors());

    let sysloop = EspSystemEventLoop::take().expect("event loop");
    let nvs = EspDefaultNvsPartition::take().ok();
    let mut wifi =
        BlockingWifi::wrap(EspWifi::new(p.modem, sysloop.clone(), nvs).expect("wifi driver"), sysloop).expect("wifi wrap");
    let mut ssid = heapless::String::<32>::new();
    ssid.push_str(WIFI_SSID).expect("ssid length");
    let mut password = heapless::String::<64>::new();
    password.push_str(WIFI_PASS).expect("password length");
    let auth_method = if WIFI_PASS.is_empty() { AuthMethod::None } else { AuthMethod::WPA2Personal };
    wifi.set_configuration(&Configuration::Client(ClientConfiguration { ssid, password, auth_method, ..Default::default() }))
        .expect("wifi config");
    wifi.start().expect("wifi start");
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
                println!("# DONE");
                idle();
            }
        }
    }
    wifi.wait_netif_up().expect("netif up");
    unsafe { sys::esp_wifi_set_ps(sys::wifi_ps_type_t_WIFI_PS_NONE) };
    let ip = wifi.wifi().sta_netif().get_ip_info().expect("ip info");
    let ap = wifi.wifi().get_ap_info().ok();
    println!(
        "# wifi_up_ms={} attempts={attempt} ip={} channel={} rssi_dbm={}",
        t.elapsed().as_millis(),
        ip.ip,
        ap.as_ref().map(|a| a.channel).unwrap_or(0),
        rssi()
    );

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
    let gw: SocketAddr = GATEWAY.parse().expect("gateway address");

    println!("side,run,transport,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us,e2e_us,rssi_dbm,lora_tx_us");
    let per = WARMUP + RUNS;
    let (mut failures, mut lora_seq) = (0usize, 0u8);
    for i in 0..2 * per {
        let lora = if SCHEDULE == "alternate" { i % 2 == 1 } else { i >= per };
        let j = if SCHEDULE == "alternate" { i / 2 } else { i % per };
        let measured = j >= WARMUP;
        let r = j.wrapping_sub(WARMUP);
        let tname = if lora { "lora" } else { "wifi" };
        let t = Instant::now();
        let (res, connect_us, rssi_s, lora_us, lora_line) = if lora {
            let mut ch = LoraChannel { radio: &mut radio, seq: lora_seq, next_tx: 1, next_rx: 2, stats: Stats::default() };
            lora_seq = lora_seq.wrapping_add(1);
            let res = run_initiator(&mut ch, &cfg, &mut versions);
            let st = ch.stats;
            let tx_sum: u64 = st.tx_us.iter().sum();
            let j_ = |v: &[String]| v.join(";");
            let line = format!(
                "# lora run={i} transport_run={j} measured={} tx_us={} tx_frags={} rx_frags={} rx_rssi_dbm={} rx_snr_db={} ignored_packets={} bad_crc_packets={}",
                measured as u8,
                j_(&st.tx_us.iter().map(|x| x.to_string()).collect::<Vec<_>>()),
                j_(&st.tx_frags.iter().map(|x| x.to_string()).collect::<Vec<_>>()),
                j_(&st.rx_frags.iter().map(|x| x.to_string()).collect::<Vec<_>>()),
                j_(&st.rx.iter().map(|x| x.0.to_string()).collect::<Vec<_>>()),
                j_(&st.rx.iter().map(|x| x.1.to_string()).collect::<Vec<_>>()),
                st.ignored,
                st.bad_crc
            );
            (res, String::new(), st.rx.last().map(|x| x.0.to_string()).unwrap_or_default(), tx_sum.to_string(), Some(line))
        } else {
            // The gateway may still be starting for the first login: retry the TCP connect for 120 s.
            let stream = loop {
                match TcpStream::connect_timeout(&gw, Duration::from_secs(5)) {
                    Ok(s) => break Ok(s),
                    Err(_) if i == 0 && t.elapsed() < Duration::from_secs(120) => std::thread::sleep(Duration::from_millis(500)),
                    Err(e) => break Err(e),
                }
            };
            match stream {
                Err(e) => (Err(zk_ead3::flow::FlowError::from(e)), String::new(), rssi(), String::new(), None),
                Ok(s) => {
                    let connect_us = t.elapsed().as_micros().to_string();
                    let _ = s.set_nodelay(true);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                    let mut ch = Framed(s);
                    (run_initiator(&mut ch, &cfg, &mut versions), connect_us, rssi(), String::new(), None)
                }
            }
        };
        let e2e_us = t.elapsed().as_micros();
        match res {
            Ok(rep) if measured => println!(
                "client,{r},{tname},{mode},{},1,,{},{},{},{},{},{},{},{},{},{connect_us},{e2e_us},{rssi_s},{lora_us}",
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
            ),
            Ok(_) => {}
            Err(e) => {
                failures += 1;
                if measured {
                    println!("client,{r},{tname},{mode},,0,\"{e}\",,,,,,,,,,{connect_us},{e2e_us},{rssi_s},{lora_us}");
                }
            }
        }
        if let Some(l) = lora_line {
            println!("{l}");
        }
    }
    println!("# failures_including_warmup={failures}");
    mem_report("end");
    println!("# DONE");
    idle();
}
