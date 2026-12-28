//! Build inputs, all read here and baked into the firmware (nothing is typed in at run time):
//!
//! * Transport: Zigbee (~/.config/zkarche/zigbee.env). The gateway build (feature `gateway`) needs no campaign folder.
//! * Campaign: the folder named by `ZKLOGIN_DEVICE_DIR` (written by scripts/run_login_campaign.sh
//!   from the zkead CLI's output, under results/login/<campaign>/device/, ignored by git):
//!   `config.txt` (gateway=IP:PORT, runs=N, warmup=W, campaign=NAME), `cred_i.bin`, `i.key`,
//!   `cred_r.bin` and, for a role campaign, `owner.pub` (32 B) and `dev.secret` (40 B, from
//!   `zkead enroll`). Without `dev.secret` the firmware runs plain EDHOC (the baseline).
use std::{env, fs, path::PathBuf};

fn fail(msg: String) -> ! {
    eprintln!("\n*** zk-esp32c6-zigbee build: {msg}\n");
    panic!("{msg}");
}

fn field<const N: usize>(input: &str, name: &str) -> [u8; N] {
    let mut values = input.lines().filter_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == name).then(|| value.trim())
    });
    let value = values.next().unwrap_or_default();
    if values.next().is_some()
        || value.len() != 2 * N
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        fail(format!(
            "zigbee.env requires one {name} with {} hex digits",
            2 * N
        ));
    }
    std::array::from_fn(|i| u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap())
}

fn zigbee_config(out: &std::path::Path) {
    println!("cargo:rerun-if-env-changed=HOME");
    let path = PathBuf::from(env::var_os("HOME").expect("HOME")).join(".config/zkarche/zigbee.env");
    println!("cargo:rerun-if-changed={}", path.display());
    let key = match fs::read_to_string(path) {
        Ok(data) => field::<16>(&data, "ZIGBEE_NETWORK_KEY"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!(
                "cargo:warning=zigbee.env missing, using insecure all-zero Zigbee placeholder"
            );
            [0; 16]
        }
        Err(_) => fail("cannot read zigbee.env".into()),
    };
    fs::write(out.join("network.bin"), key).unwrap();
}

fn main() {
    // esp-idf-sys is shared by both Cargo roles. The native port and glue
    // are common. Select both role-specific 1.6.9 archives together.
    use embuild::espidf::sysenv;
    sysenv::cfg_args().unwrap().output();
    let mut link = sysenv::link_args().unwrap();
    for lib in ["libesp_zb_api", "libzboss_stack"] {
        let name = format!("{lib}.zczr.a");
        let mut found = false;
        for arg in &mut link.args {
            if arg.ends_with(&name) {
                found = true;
                if env::var_os("CARGO_FEATURE_DEVICE").is_some() {
                    *arg = arg.replace(&name, &format!("{lib}.ed.a"));
                }
            }
        }
        assert!(found, "missing Zigbee library {name}");
    }
    link.output();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());

    zigbee_config(&out);
    println!("cargo:rerun-if-env-changed=ZKLOGIN_DEVICE_DIR");
    if env::var("CARGO_FEATURE_GATEWAY").is_ok() {
        fs::write(out.join("login_config.rs"), "").unwrap();
        return;
    }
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
            .find_map(|l| {
                l.strip_prefix(&format!("{k}="))
                    .map(|v| v.trim().to_string())
            })
            .unwrap_or_else(|| fail(format!("config.txt: {k}= missing")))
    };
    let (gateway, runs, warmup, campaign) =
        (get("gateway"), get("runs"), get("warmup"), get("campaign"));
    runs.parse::<usize>()
        .unwrap_or_else(|_| fail("runs not a number".into()));
    warmup
        .parse::<usize>()
        .unwrap_or_else(|_| fail("warmup not a number".into()));
    let cred_i = read("cred_i.bin", true).unwrap();
    let i_key = read("i.key", true).unwrap();
    let cred_r = read("cred_r.bin", true).unwrap();
    if i_key.len() != 32 {
        fail("i.key must be 32 bytes".into());
    }
    let secret = read("dev.secret", false);
    let owner = read("owner.pub", secret.is_some());
    if secret.as_ref().is_some_and(|s| s.len() != 40)
        || owner.as_ref().is_some_and(|o| o.len() != 32)
    {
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
