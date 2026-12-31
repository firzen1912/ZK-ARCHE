//! E3r on the ESP32-S3: complete ZK-ARCHE logins over Bluetooth LE (design: docs/radio-comparison.md).
//! The device is a GATT peripheral offering a byte pipe; a host bridge (scripts/ble_bridge.py) connects as
//! central and relays the pipe to `zkead serve` over TCP, so the gateway code is unchanged. The login itself
//! is the same `zk_ead3::flow::run_initiator` as over Wi-Fi, framed with the same 2-byte lengths.
//!
//! GATT service `ZKA_SVC`:
//!   TX   (notify): device -> bridge bytes of the framed stream, in chunks of (ATT MTU - 3)
//!   RX   (write):  bridge -> device bytes of the framed stream
//!   CTRL (notify + write): device notifies 0x01 = "open a gateway connection", 0x00 = "close it";
//!                  the bridge writes 0x01 once its TCP connection to the gateway is up.
//! Prints raw CSV rows like the Wi-Fi firmware (with ATT MTU in place of RSSI) and `# DONE`.

use curve25519_dalek::scalar::Scalar;
use esp32_nimble::{uuid128, BLEAdvertisementData, BLEDevice, NimbleProperties, NimbleSub};
use esp_idf_svc::sys;
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU16, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use zk_ead3::flow::{run_initiator, Channel, InitiatorConfig, RoleClaim, VersionStore, DEFAULT_K_MIN};
use zk_ead3::owner::OwnerPublic;
use zk_ead3::role_proof::{self, RoleSecret};

include!(concat!(env!("OUT_DIR"), "/login_config.rs"));

const DEVICE_NAME: &str = "zkarche-ble-c";

fn mem_report(tag: &str) {
    let min_free = unsafe { sys::esp_get_minimum_free_heap_size() };
    let int_min = unsafe { sys::heap_caps_get_minimum_free_size(sys::MALLOC_CAP_INTERNAL) };
    let stack_unused = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    println!(
        "# mem_{tag} heap_min_free_bytes={min_free} internal_min_free_bytes={int_min} \
         main_stack_configured_bytes={} main_stack_unused_bytes={stack_unused}",
        sys::CONFIG_ESP_MAIN_TASK_STACK_SIZE
    );
}

/// Bytes the bridge wrote to RX, waiting to be read by the login.
#[derive(Default)]
struct Inbox {
    q: Mutex<VecDeque<u8>>,
    cv: Condvar,
}

impl Inbox {
    fn push(&self, b: &[u8]) {
        self.q.lock().unwrap().extend(b.iter().copied());
        self.cv.notify_all();
    }
    fn take(&self, n: usize, timeout: Duration) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut q = self.q.lock().unwrap();
        while q.len() < n {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "ble receive timeout"));
            }
            q = self.cv.wait_timeout(q, left).unwrap().0;
        }
        Ok(q.drain(..n).collect())
    }
    fn clear(&self) {
        self.q.lock().unwrap().clear();
    }
}

type Chr = Arc<esp32_nimble::utilities::mutex::Mutex<esp32_nimble::BLECharacteristic>>;

/// The framed EDHOC byte stream over the TX/RX characteristics.
struct BleChannel<'a> {
    tx: &'a Chr,
    inbox: &'a Inbox,
    conn: u16,
    chunk: usize,
}

impl BleChannel<'_> {
    fn notify(&self, bytes: &[u8]) -> io::Result<()> {
        for part in bytes.chunks(self.chunk) {
            // NimBLE refuses a notification when its buffers are full: retry briefly.
            let mut tries = 0;
            loop {
                match self.tx.lock().notify_with(part, self.conn) {
                    Ok(()) => break,
                    Err(_) if tries < 200 => {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => return Err(io::Error::other(format!("notify: {e:?}"))),
                }
            }
        }
        Ok(())
    }
}

impl Channel for BleChannel<'_> {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let len = u16::try_from(msg.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
        let mut buf = Vec::with_capacity(2 + msg.len());
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(msg);
        self.notify(&buf)
    }
    fn recv(&mut self) -> io::Result<Vec<u8>> {
        let len = self.inbox.take(2, Duration::from_secs(10))?;
        let n = u16::from_be_bytes([len[0], len[1]]) as usize;
        self.inbox.take(n, Duration::from_secs(10))
    }
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = 0u32; // classic ESP32 build: no PSRAM, so esp_psram_get_size is not linked
    let mode = if DEV_SECRET.is_some() { "edhoc+policy+role" } else { "edhoc" };
    println!("# board=esp32-devkit chip=esp32 cpu_mhz={mhz} psram_bytes={psram}");
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    println!("# campaign={CAMPAIGN} mode={mode} gateway={GATEWAY} warmup={WARMUP} runs={RUNS}");
    println!("# transport=ble-gatt peripheral byte-pipe framed(2-byte length) via host bridge; esp32 wifi disabled");
    // With the Bluetooth radio on, ESP-IDF documents the hardware RNG as a true random number generator.
    println!("# rng_note=radio_on_hw_rng_is_true_rng (esp_fill_random with Bluetooth enabled)");
    println!("# version_store=in_ram_for_campaign (not persisted to flash)");
    println!("# timer=std::time::Instant (esp_timer, microsecond resolution)");
    mem_report("boot");

    let ble = BLEDevice::take();
    let _ = ble.set_preferred_mtu(517);
    let server = ble.get_server();
    let conn = Arc::new(AtomicU16::new(u16::MAX));
    let mtu = Arc::new(AtomicU16::new(23));
    let ctrl_state = Arc::new((Mutex::new(0u8), Condvar::new()));
    let subscribed = Arc::new(AtomicU8::new(0));
    let inbox = Arc::new(Inbox::default());

    {
        let (conn, mtu) = (conn.clone(), mtu.clone());
        server.on_connect(move |srv, desc| {
            conn.store(desc.conn_handle(), Ordering::SeqCst);
            mtu.store(desc.mtu(), Ordering::SeqCst);
            // 7.5 ms connection interval, no latency, 4 s supervision timeout: fastest the spec allows.
            let _ = srv.update_conn_params(desc.conn_handle(), 6, 6, 0, 400);
        });
    }
    {
        let (conn, subscribed) = (conn.clone(), subscribed.clone());
        server.on_disconnect(move |_desc, _reason| {
            // NimBLE re-advertises on disconnect; the bridge must connect and subscribe again.
            conn.store(u16::MAX, Ordering::SeqCst);
            subscribed.store(0, Ordering::SeqCst);
        });
    }
    let svc = server.create_service(uuid128!("5a4b4152-4348-452d-424c-450000000001"));
    let tx = svc.lock().create_characteristic(uuid128!("5a4b4152-4348-452d-424c-450000000002"), NimbleProperties::NOTIFY);
    let rx = svc.lock().create_characteristic(
        uuid128!("5a4b4152-4348-452d-424c-450000000003"),
        NimbleProperties::WRITE | NimbleProperties::WRITE_NO_RSP,
    );
    let ctrl = svc.lock().create_characteristic(
        uuid128!("5a4b4152-4348-452d-424c-450000000004"),
        NimbleProperties::NOTIFY | NimbleProperties::WRITE,
    );
    {
        let inbox = inbox.clone();
        rx.lock().on_write(move |args| inbox.push(args.recv_data()));
    }
    {
        let st = ctrl_state.clone();
        ctrl.lock().on_write(move |args| {
            if let Some(b) = args.recv_data().first() {
                *st.0.lock().unwrap() = *b;
                st.1.notify_all();
            }
        });
    }
    for c in [&tx, &ctrl] {
        let s = subscribed.clone();
        c.lock().on_subscribe(move |_, _, sub| {
            if sub.contains(NimbleSub::NOTIFY) {
                s.fetch_add(1, Ordering::SeqCst);
            }
        });
    }
    let adv = ble.get_advertising();
    adv.lock()
        .set_data(BLEAdvertisementData::new().name(DEVICE_NAME).add_service_uuid(uuid128!("5a4b4152-4348-452d-424c-450000000001")))
        .expect("advertising data");
    adv.lock().start().expect("advertising");
    println!("# ble_advertising name={DEVICE_NAME}");

    let t = Instant::now();
    let ready = |timeout: Duration| -> bool {
        let deadline = Instant::now() + timeout;
        while conn.load(Ordering::SeqCst) == u16::MAX || subscribed.load(Ordering::SeqCst) < 2 {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    };
    while !ready(Duration::from_secs(3600)) {}
    // Give the MTU exchange a moment, then read the negotiated value from the connection.
    std::thread::sleep(Duration::from_millis(500));
    let handle = conn.load(Ordering::SeqCst);
    let mut desc = sys::ble_gap_conn_desc::default();
    if unsafe { sys::ble_gap_conn_find(handle, &mut desc) } == 0 {
        let m = unsafe { sys::ble_att_mtu(handle) };
        if m > 0 {
            mtu.store(m, Ordering::SeqCst);
        }
        println!(
            "# ble_connected_ms={} conn_itvl_1_25ms={} latency={} supervision_10ms={} att_mtu={}",
            t.elapsed().as_millis(),
            desc.conn_itvl,
            desc.conn_latency,
            desc.supervision_timeout,
            mtu.load(Ordering::SeqCst)
        );
    }
    let mut phy_tx = 0u8;
    let mut phy_rx = 0u8;
    if unsafe { sys::ble_gap_read_le_phy(handle, &mut phy_tx, &mut phy_rx) } == 0 {
        println!("# ble_phy tx={phy_tx} rx={phy_rx} (1 = 1M, 2 = 2M)");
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

    let notify_ctrl = |v: u8| -> io::Result<()> {
        ctrl.lock().notify_with(&[v], conn.load(Ordering::SeqCst)).map_err(|e| io::Error::other(format!("ctrl: {e:?}")))
    };
    let wait_ack = || -> bool {
        let (m, cv) = &*ctrl_state;
        let mut g = m.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while *g != 1 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            g = cv.wait_timeout(g, left).unwrap().0;
        }
        *g = 0;
        true
    };

    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us,e2e_us,att_mtu");
    let mut failures = 0usize;
    for run in 0..(WARMUP + RUNS) {
        let measured = run >= WARMUP;
        let r = run.wrapping_sub(WARMUP);
        let m = mtu.load(Ordering::SeqCst);
        inbox.clear();
        // A dropped link is waited out (the bridge reconnects), not counted as 300 failed logins.
        if conn.load(Ordering::SeqCst) == u16::MAX || subscribed.load(Ordering::SeqCst) < 2 {
            println!("# ble_reconnect_wait run={run}");
            if !ready(Duration::from_secs(120)) {
                println!("# FAILED no bridge for 120 s");
                break;
            }
        }
        let t = Instant::now();
        // "Open": the bridge connects to the gateway and acknowledges; timed like a TCP connect.
        if notify_ctrl(1).is_err() || !wait_ack() {
            failures += 1;
            if measured {
                println!("client,{r},{mode},,0,\"bridge did not open\",,,,,,,,,,,,{m}");
            }
            continue;
        }
        let connect_us = t.elapsed().as_micros();
        let mut ch = BleChannel { tx: &tx, inbox: &inbox, conn: conn.load(Ordering::SeqCst), chunk: (m as usize).saturating_sub(3).max(20) };
        let res = run_initiator(&mut ch, &cfg, &mut versions);
        let e2e_us = t.elapsed().as_micros();
        let _ = notify_ctrl(0);
        match res {
            Ok(rep) if measured => println!(
                "client,{r},{mode},{},1,,{},{},{},{},{},{},{},{},{},{connect_us},{e2e_us},{m}",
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
                    println!("client,{r},{mode},,0,\"{e}\",,,,,,,,,,{connect_us},{e2e_us},{m}");
                }
            }
        }
        // Let the bridge close the gateway connection before the next login.
        std::thread::sleep(Duration::from_millis(20));
    }
    println!("# failures_including_warmup={failures}");
    mem_report("end");
    println!("# DONE");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}
