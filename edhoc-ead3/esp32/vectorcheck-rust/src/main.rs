//! Known-answer check of the Rust role proof (zk_ead3::role_proof) ON the ESP32-S3.
//! Runs every case of vectors/role_proof.json (embedded at build time by build.rs): H, the
//! commitment, the session id, the proof bytes from the recorded draws, verification, and that
//! every negative proof is rejected. One line per vector, then `# VECTORS PASS n/n` (or FAIL)
//! and `# DONE`. No timing, no randomness.

use curve25519_dalek::scalar::Scalar;
use esp_idf_svc::sys;
use rand::{CryptoRng, RngCore};
use zk_ead3::role_proof::{self, ProofContext, RolePolicy, RoleSecret};

pub struct Case {
    seed: u64,
    roles: &'static [u64],
    role: u64,
    blind: &'static [u8; 32],
    commitment: &'static [u8; 32],
    sid: &'static [u8; 32],
    m1: &'static [u8],
    m2: &'static [u8],
    cred: &'static [u8],
    draws: &'static [u8],
    proof: &'static [u8],
    negative: &'static [&'static [u8]],
}

mod vectors {
    use super::Case;
    include!(concat!(env!("OUT_DIR"), "/vectors.rs"));
}

/// Replays recorded 64-byte draws; any other request is recorded as a failure.
struct Scripted {
    data: &'static [u8],
    bad: bool,
}
impl RngCore for Scripted {
    fn next_u32(&mut self) -> u32 {
        self.bad = true;
        0
    }
    fn next_u64(&mut self) -> u64 {
        self.bad = true;
        0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if dest.len() != 64 || self.data.len() < 64 {
            self.bad = true;
            dest.fill(0);
            return;
        }
        let (head, rest) = self.data.split_at(64);
        dest.copy_from_slice(head);
        self.data = rest;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for Scripted {}

/// `Ok(negatives rejected)` if the case passes, else the first failed check.
fn check(v: &Case) -> Result<usize, (&'static str, usize)> {
    let policy = RolePolicy::new(v.roles.to_vec()).map_err(|_| ("policy", 0))?;
    let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(*v.blind)).ok_or(("blind", 0))?;
    let commitment = role_proof::commit(v.role, &blind);
    if commitment.compress().as_bytes() != v.commitment {
        return Err(("commitment", 0));
    }
    let sid = role_proof::session_id(v.m1, v.m2);
    if &sid != v.sid {
        return Err(("session_id", 0));
    }
    let ctx = ProofContext { session_id: &sid, device_cred: v.cred };
    let mut rng = Scripted { data: v.draws, bad: false };
    let proof = role_proof::prove(&mut rng, &policy, &RoleSecret { role: v.role, blind }, &commitment, &ctx)
        .map_err(|_| ("prove", 0))?;
    if rng.bad || !rng.data.is_empty() {
        return Err(("draw_count", 0));
    }
    if proof != v.proof {
        return Err(("proof_bytes", 0));
    }
    if role_proof::verify(&policy, &commitment, &ctx, &proof).is_err() {
        return Err(("verify", 0));
    }
    if role_proof::verify(&policy, &commitment, &ctx, &proof[..proof.len() - 1]).is_ok() {
        return Err(("short_proof_accepted", 0));
    }
    let rejected = v
        .negative
        .iter()
        .filter(|bad| role_proof::verify(&policy, &commitment, &ctx, bad).is_err())
        .count();
    if rejected != v.negative.len() {
        return Err(("negative_accepted", rejected));
    }
    Ok(rejected)
}

fn main() {
    sys::link_patches();
    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    println!("# vectorcheck impl=rust chip={} target_arch={} cpu_mhz={mhz}", option_env!("MCU").unwrap_or("esp32s3"), std::env::consts::ARCH);
    println!("# idf={} build=release opt-level=3", env!("ESP_IDF_VERSION", "unknown"));
    println!("# vectors_sha256={} cases={}", vectors::JSON_SHA256, vectors::CASES.len());

    let h_ok = role_proof::h_generator().compress().as_bytes() == vectors::H;
    println!("vector,H,{}", if h_ok { "PASS" } else { "FAIL" });

    let (mut passed, mut negs, mut neg_total) = (0usize, 0usize, 0usize);
    let mut first_fail = None;
    for (i, v) in vectors::CASES.iter().enumerate() {
        neg_total += v.negative.len();
        let (rejected, status) = match check(v) {
            Ok(r) => {
                passed += 1;
                (r, "PASS".to_string())
            }
            Err((why, r)) => {
                first_fail.get_or_insert(why);
                (r, format!("FAIL:{why}"))
            }
        };
        negs += rejected;
        println!(
            "vector,{i},seed={},n={},role={},neg_rejected={rejected}/{},{status}",
            v.seed,
            v.roles.len(),
            v.role,
            v.negative.len()
        );
        unsafe { sys::vTaskDelay(1) }; // let the idle task feed the watchdog
    }
    let count = vectors::CASES.len();
    if h_ok && passed == count && negs == neg_total {
        println!(
            "# VECTORS PASS {passed}/{count} (H ok, {passed} byte-identical proofs verified, {negs}/{neg_total} negative proofs rejected)"
        );
    } else {
        println!(
            "# VECTORS FAIL {passed}/{count} passed, H={}, negatives {negs}/{neg_total}, first={}",
            if h_ok { "ok" } else { "bad" },
            first_fail.unwrap_or("none")
        );
    }
    let min_free_heap = unsafe { sys::esp_get_minimum_free_heap_size() };
    let stack_free_words = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    println!("# min_free_heap_bytes={min_free_heap} main_stack_unused_bytes={}", stack_free_words * 4);
    println!("# DONE");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
