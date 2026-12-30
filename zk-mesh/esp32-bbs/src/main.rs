use esp32_bbs::{session_hash, Device};
use esp_idf_svc::sys;

// One presentation takes minutes on this chip (see README), so: 1 warm-up and 5 timed runs.
const WARMUP: u32 = 1;
const RUNS: u32 = 5;

fn micros() -> i64 {
    // SAFETY: ESP-IDF initializes the monotonic timer before app_main.
    unsafe { sys::esp_timer_get_time() }
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    let device = Device::embedded();
    // SAFETY: both queries take no arguments and run after IDF startup.
    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    println!("# chip=esp32s3 cpu_mhz={mhz} warmup={WARMUP} runs={RUNS}");
    println!("# rng_note=radio_off_during_benchmark");
    primitives();
    println!("# disclosure=network_period");
    bench(&device, Device::present);
    println!("# DONE");
}

fn bench(
    device: &Device,
    present: fn(
        &Device,
        &[u8; 32],
    ) -> Result<esp32_bbs::presentation::Presentation, esp32_bbs::MeshError>,
) {
    let before = unsafe { sys::esp_get_free_heap_size() };
    println!("# free_heap_before_bytes={before}");
    println!("round,present_us,nym_us");
    for i in 0..WARMUP + RUNS {
        let ph = session_hash(i);
        if i < WARMUP {
            println!("# start round={i} t_us={}", micros());
        }
        let start = micros();
        let presentation = present(device, &ph).unwrap();
        let present_us = micros() - start;
        let start = micros();
        let nym = device.nym().unwrap();
        let nym_us = micros() - start;
        assert_eq!(presentation.pseudonym, nym);
        if i == 0 {
            println!("# proof_bytes={}", presentation.proof.len());
        }
        if i >= WARMUP {
            println!("{},{present_us},{nym_us}", i - WARMUP);
        } else {
            println!("# warmup={i} present_us={present_us} nym_us={nym_us}");
        }
    }
    // SAFETY: null selects the calling task. ESP-IDF reports bytes.
    let unused = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    let after = unsafe { sys::esp_get_free_heap_size() };
    println!("# free_heap_after_bytes={after} main_stack_unused_bytes={unused}");
}

/// Diagnostic: time the BLS12-381 primitives the presentation is built from.
fn primitives() {
    use bls12_381_plus::{G1Projective, Scalar};
    let g = G1Projective::GENERATOR;
    let start = micros();
    let mut p = g;
    for _ in 0..100 {
        p = p.double();
    }
    let dbl = (micros() - start) as f64 / 100.0;
    let start = micros();
    for _ in 0..100 {
        p = p + g;
    }
    let add = (micros() - start) as f64 / 100.0;
    let k = Scalar::from(0x1234_5678_9abc_def1u64) * Scalar::from(0x0fed_cba9_8765_4321u64);
    let start = micros();
    let mut q = g;
    for _ in 0..3 {
        q = q * k;
    }
    let mul = (micros() - start) as f64 / 3.0;
    let start = micros();
    let mut s = k;
    for _ in 0..1000 {
        s = s * k;
    }
    let smul = (micros() - start) as f64 / 1000.0;
    let x = bls12_381_plus::fp::Fp::one().double().double() + bls12_381_plus::fp::Fp::one();
    let start = micros();
    let mut y = x;
    for _ in 0..1000 {
        y = y * x;
    }
    let fmul = (micros() - start) as f64 / 1000.0;
    let start = micros();
    for _ in 0..1000 {
        y = y.square();
    }
    let fsq = (micros() - start) as f64 / 1000.0;
    println!("# prim fp_mul_us={fmul:.2} fp_square_us={fsq:.2} fcheck={}", bool::from(y.is_zero()) as u8);
    println!("# prim g1_double_us={dbl:.1} g1_add_us={add:.1} g1_scalar_mul_us={mul:.0} scalar_mul_us={smul:.2} check={}", bool::from((p + q).is_identity()) as u8 + (s == k) as u8);
}
