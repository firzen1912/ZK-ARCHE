//! Timing-leakage test (dudect style) of the Rust role prover on the ESP32-S3.
//!
//! Times `zk_ead3::role_proof::prove` -- the call the device makes in every measured login
//! (src/flow.rs) -- over the 4-role policy {1,2,3,4}, with the CPU cycle counter (CCOUNT).
//! For every sample the true role is drawn uniformly at random (random interleaving, so slow
//! drift cannot line up with one role), the enrolled secret is drawn from a pool of fresh
//! enrollments of that role (so no single blind stands in for a role), the session id is fresh,
//! and the prover draws its own fresh randomness from OsRng as in a login.
//!
//! v2 (after the v1 run showed a role-dependent shift): two more factors, each drawn at random
//! per sample and independently of the role, so their effect can be separated from the role's:
//!   layout  F = the chosen secret is first copied (outside the timed region) into one fixed slot
//!               that every role shares, as on a real device (one secret at one address);
//!           P = the prover reads the secret straight from the pool (as in v1). The pool is
//!               interleaved by role and an entry is 200 bytes, so an entry's offset modulo 32
//!               is 8 * role_index: in P the secret's alignment is tied to the role.
//!   order   A = policy [1,2,3,4];  D = policy [4,3,2,1] (the true role's branch position then
//!               differs from its value).
//! F is drawn with probability 3/4 (the main test), P with 1/4 (diagnostic).
//!
//! Output (USB serial), one line per sample, nothing aggregated on the device:
//!   S,<sample>,<role>,<pool_index>,<layout F|P>,<order A|D>,<cycles>,<esp_timer_us>
//! plus '#'-prefixed details and '# DONE' at the end. Every VERIFY_EVERY-th proof is verified
//! (outside the timed region) so the test is known to time valid proofs.
#![feature(asm_experimental_arch)]

use esp_idf_svc::sys;
use rand::rngs::OsRng;
use rand::RngCore;
use std::time::Duration;
use zk_ead3::role_proof::{self, ProofContext, RolePolicy};

const N_ROLES: usize = 4;
const POOL_PER_ROLE: usize = 64;
const WARMUP: usize = 8;
const SAMPLES: usize = 40_000;
const VERIFY_EVERY: usize = 100;

#[inline(always)]
fn ccount() -> u32 {
    let x: u32;
    // CCOUNT: the Xtensa core's cycle counter, one count per CPU clock cycle.
    unsafe { core::arch::asm!("rsr.ccount {0}", out(reg) x) };
    x
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = unsafe { sys::esp_psram_get_size() };
    let mut boot_id = [0u8; 8];
    OsRng.fill_bytes(&mut boot_id);
    let boot_id: String = boot_id.iter().map(|b| format!("{b:02x}")).collect();
    println!("# leak boot_id={boot_id}");
    println!("# board=seeed-xiao-esp32s3-plus chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram}");
    println!("# idf={} build=release opt-level=3 lto=thin", env!("ESP_IDF_VERSION", "unknown"));
    println!("# timer=ccount (Xtensa CCOUNT, CPU cycles; read on the main task, pinned to one core)");
    println!("# rng=OsRng (esp_fill_random); radio off, so not a true RNG (timing only)");
    println!(
        "# leak_firmware=v2 policy=1..{N_ROLES} (order A or D per sample) pool_per_role={POOL_PER_ROLE} warmup={WARMUP} samples={SAMPLES} verify_every={VERIFY_EVERY}"
    );

    let policy = RolePolicy::first_n(N_ROLES).expect("policy");
    let policy_desc = RolePolicy::new((1..=N_ROLES as u64).rev().collect()).expect("policy");
    let cred = zk_ead3::testkeys::bytes(zk_ead3::testkeys::CRED_I);

    // One interleaved pool (index = j * N_ROLES + role_index): fresh enrollments for every role.
    let mut pool = Vec::with_capacity(POOL_PER_ROLE * N_ROLES);
    for _ in 0..POOL_PER_ROLE {
        for &r in policy.roles() {
            pool.push(role_proof::enroll(&mut OsRng, r));
        }
        unsafe { sys::vTaskDelay(1) }; // let the idle task feed the task watchdog
    }
    // The fixed slot every role shares in layout F (heap, allocated once; internal RAM for this size).
    let mut slot = Box::new(pool[0].clone());
    let entry = std::mem::size_of_val(&pool[0]);
    println!(
        "# pool ready pool_base={:p} entry_bytes={entry} slot={:p}",
        pool.as_ptr(),
        &*slot as *const _
    );

    let draw = |rng: &mut OsRng| {
        let k = (rng.next_u32() % N_ROLES as u32) as usize; // 4 divides 2^32: uniform
        let j = (rng.next_u32() % POOL_PER_ROLE as u32) as usize; // 64 divides 2^32: uniform
        (k, j)
    };

    let mut sid = [0u8; 32];
    for _ in 0..WARMUP {
        let (k, j) = draw(&mut OsRng);
        let (s, c) = &pool[j * N_ROLES + k];
        OsRng.fill_bytes(&mut sid);
        let ctx = ProofContext { session_id: &sid, device_cred: &cred };
        std::hint::black_box(role_proof::prove(&mut OsRng, &policy, s, c, &ctx).expect("prove"));
    }

    println!("kind,sample,role,pool_index,layout,order,cycles,timer_us");
    let mut verified = 0usize;
    for i in 0..SAMPLES {
        let (k, j) = draw(&mut OsRng);
        let fixed = OsRng.next_u32() % 4 != 0; // layout F with probability 3/4
        let desc = OsRng.next_u32() % 2 == 1; // order D with probability 1/2
        let pol = if desc { &policy_desc } else { &policy };
        let (s, c) = if fixed {
            slot.0.role = pool[j * N_ROLES + k].0.role;
            slot.0.blind = pool[j * N_ROLES + k].0.blind;
            slot.1 = pool[j * N_ROLES + k].1;
            (&slot.0, &slot.1)
        } else {
            (&pool[j * N_ROLES + k].0, &pool[j * N_ROLES + k].1)
        };
        OsRng.fill_bytes(&mut sid);
        let ctx = ProofContext { session_id: &sid, device_cred: &cred };

        let us0 = unsafe { sys::esp_timer_get_time() };
        let c0 = ccount();
        let proof = role_proof::prove(&mut OsRng, pol, s, c, &ctx);
        let c1 = ccount();
        let us1 = unsafe { sys::esp_timer_get_time() };
        let proof = std::hint::black_box(proof).expect("prove");

        if i % VERIFY_EVERY == 0 {
            role_proof::verify(pol, c, &ctx, &proof).expect("verify");
            verified += 1;
        }
        drop(proof);
        let (lay, ord) = (if fixed { 'F' } else { 'P' }, if desc { 'D' } else { 'A' });
        println!("S,{i},{},{j},{lay},{ord},{},{}", s.role, c1.wrapping_sub(c0), us1 - us0);
        // Block for 2 FreeRTOS ticks (20 ms at 100 Hz) so the idle task runs and feeds the task
        // watchdog; outside the timed region. (std::thread::sleep below one tick busy-waits in
        // ESP-IDF's usleep, which starved the idle task in a first smoke test.)
        unsafe { sys::vTaskDelay(2) };
    }

    let min_free_heap = unsafe { sys::esp_get_minimum_free_heap_size() };
    println!("# verified_ok={verified} min_free_heap_bytes={min_free_heap}");
    println!("# DONE");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}
