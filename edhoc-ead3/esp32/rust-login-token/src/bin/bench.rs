//! Token baseline vs role proof on the ESP32-S3, one boot (same session): for 2 and 4 roles,
//! * the role proof's prove and verify (the loop of esp32/rust/src/main.rs: every allowed role
//!   enrolled once, cases shuffled each round) and the device's owner-signature check of the policy;
//! * the non-private role token: the full gateway check (`check_token`: Ed25519 verify_strict,
//!   decoding, credential binding, expiry, role in R; what a device would run to admit a peer),
//!   the signature check and decoding alone, and the device's only extra work (wrap it as EAD_3).
//!
//! Prints raw CSV rows only (`round,n_roles,op,role,ns,bytes`) and `#`-prefixed machine details,
//! then `# DONE`. Nothing is averaged here; the host script saves the serial output.

use esp_idf_svc::sys;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use std::hint::black_box;
use std::time::Instant;
use zk_ead3::flow::token::{check_token, encode_token_ead3};
use zk_ead3::owner::{gateway_id, OwnerKey, Policy, RoleToken};
use zk_ead3::role_proof::{self, ProofContext, RolePolicy};
use zk_ead3::testkeys::{bytes, CRED_I, CRED_R};

const SIZES: [usize; 2] = [2, 4];
const WARMUP: usize = 3;
const RUNS: usize = 100;
/// Fixed clock for the token's expiry check (the board has none); the token expires far later.
const NOW: u64 = 1_800_000_000;
const ENROLLED_ROLE: u64 = 2;

// A few dozen cases built once, never moved in a timed region: the size difference doesn't matter,
// and boxing would change the code that produced results/token_baseline/20270102_microbench/s3.
#[allow(clippy::large_enum_variant)]
enum Case {
    Role {
        n: usize,
        p: RolePolicy,
        s: role_proof::RoleSecret,
        c: curve25519_dalek::ristretto::RistrettoPoint,
        policy_wire: Vec<u8>,
    },
    Token {
        n: usize,
        p: RolePolicy,
        op: &'static str,
    },
}

fn main() {
    sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    let mhz = unsafe { sys::esp_rom_get_cpu_ticks_per_us() };
    let psram = unsafe { sys::esp_psram_get_size() };
    println!("# board=seeed-xiao-esp32s3-plus chip=esp32s3 cpu_mhz={mhz} psram_bytes={psram}");
    println!(
        "# idf={} build=release opt-level=3",
        env!("ESP_IDF_VERSION", "unknown")
    );
    println!("# firmware=esp32/rust-login-token bin zk-ead3-esp32-token-bench");
    // As in esp32/rust: radio off, so the hardware RNG is not a true RNG. Fine for timing only.
    println!("# rng_note=radio_off_during_benchmark");
    println!("# timer=std::time::Instant (esp_timer, microsecond resolution; ns column is a multiple of 1000)");
    println!("# warmup={WARMUP} runs={RUNS} sizes=2,4 enrolled_token_role={ENROLLED_ROLE}");

    let sid = [0x5au8; 32];
    let cred = bytes(CRED_I);
    let ctx = ProofContext {
        session_id: &sid,
        device_cred: &cred,
    };
    let owner = OwnerKey::generate(&mut OsRng);
    let owner_pub = owner.public();
    let token = RoleToken {
        owner_id: owner.id(),
        cred_hash: RoleToken::cred_hash(&cred),
        role: ENROLLED_ROLE,
        not_after: NOW + 365 * 86_400,
        version: 1,
    };
    let token_wire = token.sign(&owner).expect("sign token");
    println!("# token_bytes={}", token_wire.len());

    let mut cases = Vec::new();
    for &n in &SIZES {
        let p = RolePolicy::first_n(n).expect("policy");
        let policy_wire = Policy {
            owner_id: owner.id(),
            network_id: 1,
            gateway: gateway_id(&bytes(CRED_R)),
            version: 1,
            not_after: u64::MAX,
            roles: p.clone(),
        }
        .sign(&owner)
        .expect("sign policy");
        for &role in p.roles() {
            let (s, c) = role_proof::enroll(&mut OsRng, role);
            cases.push(Case::Role {
                n,
                p: p.clone(),
                s,
                c,
                policy_wire: policy_wire.clone(),
            });
        }
        for op in ["token_check", "token_verify", "token_attach"] {
            cases.push(Case::Token {
                n,
                p: p.clone(),
                op,
            });
        }
    }

    println!("round,n_roles,op,role,ns,bytes");
    for round in 0..(WARMUP + RUNS) {
        cases.shuffle(&mut OsRng);
        let mut rows = Vec::new();
        for case in &cases {
            match case {
                Case::Role {
                    n,
                    p,
                    s,
                    c,
                    policy_wire,
                } => {
                    let t = Instant::now();
                    let back = Policy::verify(&owner_pub, black_box(policy_wire)).expect("policy");
                    let policy_ns = t.elapsed().as_nanos();
                    assert_eq!(back.roles, *p);
                    let t = Instant::now();
                    let proof = role_proof::prove(&mut OsRng, p, s, c, &ctx).expect("prove");
                    let prove_ns = t.elapsed().as_nanos();
                    let t = Instant::now();
                    role_proof::verify(p, c, &ctx, &proof).expect("verify");
                    let verify_ns = t.elapsed().as_nanos();
                    rows.push(format!(
                        "{n},policy_check,{},{policy_ns},{}",
                        s.role,
                        policy_wire.len()
                    ));
                    rows.push(format!("{n},prove,{},{prove_ns},{}", s.role, proof.len()));
                    rows.push(format!("{n},verify,{},{verify_ns},{}", s.role, proof.len()));
                }
                Case::Token { n, p, op } => {
                    let (ns, len) = match *op {
                        "token_check" => {
                            let t = Instant::now();
                            let back =
                                check_token(&owner_pub, p, &cred, black_box(&token_wire), NOW)
                                    .expect("token");
                            let ns = t.elapsed().as_nanos();
                            assert_eq!(back, token);
                            (ns, token_wire.len())
                        }
                        "token_verify" => {
                            let t = Instant::now();
                            let back = RoleToken::verify(&owner_pub, black_box(&token_wire))
                                .expect("token");
                            let ns = t.elapsed().as_nanos();
                            assert_eq!(back, token);
                            (ns, token_wire.len())
                        }
                        _ => {
                            let t = Instant::now();
                            let item = encode_token_ead3(black_box(&token_wire)).expect("ead");
                            let ns = t.elapsed().as_nanos();
                            let len = 1 + item.value.as_ref().map_or(0, |v| v.len);
                            black_box(item);
                            (ns, len)
                        }
                    };
                    rows.push(format!("{n},{op},{ENROLLED_ROLE},{ns},{len}"));
                }
            }
        }
        if round >= WARMUP {
            for r in rows {
                println!("{},{r}", round - WARMUP);
            }
        }
    }

    let min_free_heap = unsafe { sys::esp_get_minimum_free_heap_size() };
    let stack_unused = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) };
    println!("# min_free_heap_bytes={min_free_heap} main_stack_unused_bytes={stack_unused}");
    println!("# DONE");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
