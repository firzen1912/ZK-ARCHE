//! Build inputs, all read here and baked into the firmware (nothing is typed in at run time):
//!
//! * HaLow: `~/.config/zkarche/halow.env` (lines `HALOW_SSID=...`, `HALOW_PASS=...`), created by the user, read by the C
//!   component at configure time, never printed or written to the source tree. Without it the build uses
//!   placeholders that cannot join any network (compile check only).
//! * Campaign: the folder named by `ZKLOGIN_DEVICE_DIR` (written by scripts/run_login_campaign.sh
//!   from the zkead CLI's output, under results/login/<campaign>/device/, ignored by git):
//!   `config.txt` (gateway=IP:PORT, runs=N, warmup=W, campaign=NAME), `cred_i.bin`, `i.key`,
//!   `cred_r.bin` and, for a role campaign, `owner.pub` (32 B) and `dev.secret` (40 B, from
//!   `zkead enroll`). Without `dev.secret` the firmware runs plain EDHOC (the baseline).
use std::{env, fs, path::PathBuf};

fn fail(msg: String) -> ! {
    eprintln!("\n*** zk-ead3-esp32-login-halow build: {msg}\n");
    panic!("{msg}");
}

fn main() {
    embuild::espidf::sysenv::output();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());

    // HaLow credentials are read by components/halow_glue/CMakeLists.txt at ESP-IDF configure time.
    println!("cargo:rerun-if-changed={}/.config/zkarche/halow.env", env::var("HOME").unwrap_or_default());

    println!("cargo:rerun-if-env-changed=ZKLOGIN_DEVICE_DIR");
    let dir = PathBuf::from(env::var("ZKLOGIN_DEVICE_DIR").unwrap_or_else(|_| {
        fail("set ZKLOGIN_DEVICE_DIR to a campaign's device/ folder (scripts/run_login_campaign.sh does)".into())
    }));
    let read = |name: &str, required: bool| -> Option<Vec<u8>> {
        let p = dir.join(name);
        println!("cargo:rerun-if-changed={}", p.display());
        match fs::read(&p) {
            Ok(b) => Some(b),
            Err(_) if !required => None,
            Err(e) => fail(format!("{}: {e}", p.display())),
        }
    };
    let config = String::from_utf8(read("config.txt", true).unwrap()).unwrap();
    let get = |k: &str| {
        config
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")).map(|v| v.trim().to_string()))
            .unwrap_or_else(|| fail(format!("config.txt: {k}= missing")))
    };
    let (gateway, runs, warmup, campaign) = (get("gateway"), get("runs"), get("warmup"), get("campaign"));
    runs.parse::<usize>().unwrap_or_else(|_| fail("runs not a number".into()));
    warmup.parse::<usize>().unwrap_or_else(|_| fail("warmup not a number".into()));
    let cred_i = read("cred_i.bin", true).unwrap();
    let i_key = read("i.key", true).unwrap();
    let cred_r = read("cred_r.bin", true).unwrap();
    if i_key.len() != 32 {
        fail("i.key must be 32 bytes".into());
    }
    let secret = read("dev.secret", false);
    let owner = read("owner.pub", secret.is_some());
    if secret.as_ref().is_some_and(|s| s.len() != 40) || owner.as_ref().is_some_and(|o| o.len() != 32) {
        fail("dev.secret must be 40 bytes and owner.pub 32 bytes".into());
    }
    let opt = |v: &Option<Vec<u8>>| match v {
        Some(b) => format!("Some(&{b:?})"),
        None => "None".into(),
    };
    fs::write(
        out.join("login_config.rs"),
        format!(
            "const GATEWAY: &str = {gateway:?};\nconst RUNS: usize = {runs};\nconst WARMUP: usize = {warmup};\n\
             const CAMPAIGN: &str = {campaign:?};\nconst CRED_I: &[u8] = &{cred_i:?};\n\
             const I_KEY: [u8; 32] = {i_key:?};\nconst CRED_R: &[u8] = &{cred_r:?};\n\
             const DEV_SECRET: Option<&[u8; 40]> = {};\nconst OWNER_PUB: Option<&[u8; 32]> = {};\n",
            opt(&secret),
            opt(&owner)
        ),
    )
    .unwrap();
}
