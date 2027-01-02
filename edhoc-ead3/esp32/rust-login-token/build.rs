//! Copy of esp32/rust-login/build.rs with two changes: an optional `dev.token` (owner-signed role
//! token, `zktoken issue`) selects the non-private token baseline, and without `ZKLOGIN_DEVICE_DIR`
//! only the microbenchmark binary (zk-ead3-esp32-token-bench) can be built.
//!
//! Build inputs, all read here and baked into the firmware (nothing is typed in at run time):
//!
//! * Wi-Fi: `~/.config/zkarche/wifi.env` (lines `WIFI_SSID=...`, `WIFI_PASS=...`), created by the
//!   user. The build fails if it is missing. The password goes only into this build's OUT_DIR
//!   (under target/, ignored by git); it is never printed.
//! * Campaign: the folder named by `ZKLOGIN_DEVICE_DIR` (written by scripts/run_login_campaign.sh
//!   from the zkead CLI's output, under results/login/<campaign>/device/, ignored by git):
//!   `config.txt` (gateway=IP:PORT, runs=N, warmup=W, campaign=NAME), `cred_i.bin`, `i.key`,
//!   `cred_r.bin` and, for a role campaign, `owner.pub` (32 B) and `dev.secret` (40 B, from
//!   `zkead enroll`). Without `dev.secret` the firmware runs plain EDHOC (the baseline).
use std::{env, fs, path::PathBuf};

fn fail(msg: String) -> ! {
    eprintln!("\n*** zk-ead3-esp32-login build: {msg}\n");
    panic!("{msg}");
}

fn main() {
    embuild::espidf::sysenv::output();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());

    // ZKLOGIN_WIFI_ENV only lets a compile check use a stand-in file; campaigns use the default.
    println!("cargo:rerun-if-env-changed=ZKLOGIN_WIFI_ENV");
    let wifi_path = env::var("ZKLOGIN_WIFI_ENV").unwrap_or_else(|_| {
        format!("{}/.config/zkarche/wifi.env", env::var("HOME").unwrap_or_default())
    });
    println!("cargo:rerun-if-changed={wifi_path}");
    let text = fs::read_to_string(&wifi_path).unwrap_or_else(|_| {
        fail(format!(
            "Wi-Fi credentials file {wifi_path} is missing. Create it with two lines, \
             WIFI_SSID=<network name> and WIFI_PASS=<password>, then build again."
        ))
    });
    let (mut ssid, mut pass) = (None, None);
    for line in text.lines() {
        let line = line.trim();
        let unq = |v: &str| v.trim().trim_matches('"').trim_matches('\'').to_string();
        if let Some(v) = line.strip_prefix("WIFI_SSID=") {
            ssid = Some(unq(v));
        } else if let Some(v) = line.strip_prefix("WIFI_PASS=") {
            pass = Some(unq(v));
        }
    }
    let ssid = ssid.filter(|s| !s.is_empty() && s.len() <= 32)
        .unwrap_or_else(|| fail(format!("{wifi_path}: WIFI_SSID missing, empty or over 32 bytes")));
    let pass = pass.unwrap_or_default();
    if pass.len() > 64 {
        fail(format!("{wifi_path}: WIFI_PASS over 64 bytes"));
    }
    fs::write(
        out.join("wifi_config.rs"),
        format!("const WIFI_SSID: &str = {ssid:?};\nconst WIFI_PASS: &str = {pass:?};\n"),
    )
    .unwrap();

    println!("cargo:rerun-if-env-changed=ZKLOGIN_DEVICE_DIR");
    let Ok(dir) = env::var("ZKLOGIN_DEVICE_DIR") else {
        // Microbenchmark build: the login binary must not compile without a campaign.
        fs::write(
            out.join("login_config.rs"),
            "compile_error!(\"set ZKLOGIN_DEVICE_DIR to a campaign's device/ folder (scripts/run_token_campaign.py does)\");\n",
        )
        .unwrap();
        return;
    };
    let dir = PathBuf::from(dir);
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
    let token = read("dev.token", false);
    if secret.is_some() && token.is_some() {
        fail("device dir holds both dev.secret and dev.token: one campaign, one mode".into());
    }
    if token.as_ref().is_some_and(|t| t.len() != 130) {
        fail("dev.token must be 130 bytes (zktoken issue)".into());
    }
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
             const DEV_SECRET: Option<&[u8; 40]> = {};\nconst OWNER_PUB: Option<&[u8; 32]> = {};\n\
             const DEV_TOKEN: Option<&[u8; 130]> = {};\n",
            opt(&secret),
            opt(&owner),
            opt(&token)
        ),
    )
    .unwrap();
}
