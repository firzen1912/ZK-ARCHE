use esp_idf_svc::sys;
use rand::rngs::OsRng;
use std::time::{Duration, Instant};
use zk_ead3::role_proof::{self, ProofContext, RolePolicy};

pub fn run<R>(bring_up: impl FnOnce() -> Result<R, String>) -> ! {
    let mut rng = OsRng;
    let (secret, commitment) = role_proof::enroll(&mut rng, 2);
    let policy = RolePolicy::first_n(2).unwrap();
    let ctx = ProofContext {
        session_id: &[0x5a; 32],
        device_cred: &[0; 120],
    };
    let mut prove = || role_proof::prove(&mut rng, &policy, &secret, &commitment, &ctx);
    for _ in 0..3 {
        std::hint::black_box(prove().unwrap());
    }

    let mut measure = |phase: &str| {
        for i in 1..=30 {
            let start = Instant::now();
            let result = prove();
            let us = start.elapsed().as_micros();
            drop(std::hint::black_box(result.unwrap()));
            let free = unsafe { sys::esp_get_free_heap_size() };
            println!("bench,{phase},{i},{us},{free}");
        }
    };
    println!("side,phase,i,prove_us,heap_free_bytes");
    measure("before_radio");
    // Keep the driver alive through the second phase and subsequent idle loop.
    let _radio = bring_up().map_err(|e| println!("# FAILED radio: {e}"));
    std::thread::sleep(Duration::from_secs(2));
    measure("radio_up");
    println!("# DONE");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}
