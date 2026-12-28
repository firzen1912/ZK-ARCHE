//! E2 on the ESP32-S3: prove and verify times of the role proof, for 1 to 16 roles, every role;
//! then E4b: ML-KEM-768 keygen/encapsulate/decapsulate times.
//! Prints raw CSV rows only (same columns as `zkead bench`), plus `#`-prefixed machine details.
//! Nothing is averaged here; the host script saves the serial output as the raw file.

use esp_idf_svc::sys;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use std::time::Instant;
use zk_ead3::role_proof::{self, ProofContext, RolePolicy};

const SIZES: [usize; 5] = [1, 2, 4, 8, 16];
const WARMUP: usize = 3;
const RUNS: usize = 30;

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    // Machine details, so every raw file says what produced it.
    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = unsafe { sys::esp_psram_get_size() };
    println!("# board=seeed-xiao-esp32s3-plus chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram}");
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    // Without the radio on, the hardware RNG is not a true RNG (ESP-IDF docs). Fine for timing;
    // a real device must run with Wi-Fi/BT enabled or the bootloader entropy source.
    println!("# rng_note=radio_off_during_benchmark");
    println!("# warmup={WARMUP} runs={RUNS}");

    let sid = [0x5au8; 32];
    let cred = zk_ead3::testkeys::bytes(zk_ead3::testkeys::CRED_I);
    let ctx = ProofContext { session_id: &sid, device_cred: &cred };

    let mut cases = Vec::new();
    for &n in &SIZES {
        let p = RolePolicy::first_n(n).expect("policy");
        for &role in p.roles() {
            let (s, c) = role_proof::enroll(&mut OsRng, role);
            cases.push((p.clone(), s, c));
        }
    }

    println!("round,n_roles,role,prove_ns,verify_ns,proof_bytes");
    for round in 0..(WARMUP + RUNS) {
        cases.shuffle(&mut OsRng);
        for (p, s, c) in &cases {
            let t = Instant::now();
            let proof = role_proof::prove(&mut OsRng, p, s, c, &ctx).expect("prove");
            let prove_ns = t.elapsed().as_nanos();
            let t = Instant::now();
            role_proof::verify(p, c, &ctx, &proof).expect("verify");
            let verify_ns = t.elapsed().as_nanos();
            if round >= WARMUP {
                println!("{},{},{},{prove_ns},{verify_ns},{}", round - WARMUP, p.len(), s.role, proof.len());
            }
        }
    }

    // E4b on the device: ML-KEM-768 operations of the experimental PQ login. In a login the device only
    // encapsulates (the gateway generates the key and decapsulates); all three are timed for completeness.
    // Rows go into the '#' metadata so the role-proof CSV keeps its columns.
    {
        use ml_kem::kem::{Decapsulate, Encapsulate};
        use ml_kem::{KemCore, MlKem768};
        println!("# pq_note=ml-kem-768 (RustCrypto ml-kem 0.2), device role in a login: encapsulate");
        for i in 0..(WARMUP + RUNS) {
            let t = Instant::now();
            let (dk, ek) = MlKem768::generate(&mut OsRng);
            let keygen_ns = t.elapsed().as_nanos();
            let t = Instant::now();
            let (ct, k1) = ek.encapsulate(&mut OsRng).expect("encapsulate");
            let encap_ns = t.elapsed().as_nanos();
            let t = Instant::now();
            let k2 = dk.decapsulate(&ct).expect("decapsulate");
            let decap_ns = t.elapsed().as_nanos();
            assert_eq!(k1, k2);
            if i >= WARMUP {
                println!("# pq run={} keygen_ns={keygen_ns} encap_ns={encap_ns} decap_ns={decap_ns}", i - WARMUP);
            }
        }
    }

    let min_free_heap = unsafe { sys::esp_get_minimum_free_heap_size() };
    let stack_free_words = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    // ESP-IDF's FreeRTOS reports the high-water mark in bytes, not words (an earlier build multiplied by 4).
    println!("# min_free_heap_bytes={min_free_heap} main_stack_unused_bytes={stack_free_words}");
    println!("# DONE");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
