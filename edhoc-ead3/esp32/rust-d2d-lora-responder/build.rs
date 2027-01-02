use std::{env, fs, path::PathBuf};

fn main() {
    embuild::espidf::sysenv::output();
    println!("cargo:rerun-if-env-changed=ZKLOGIN_RESPONDER_DIR");
    let dir = PathBuf::from(env::var("ZKLOGIN_RESPONDER_DIR").expect("set ZKLOGIN_RESPONDER_DIR"));
    let read = |name: &str| {
        let path = dir.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        fs::read(path).unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    let config = String::from_utf8(read("config.txt")).expect("UTF-8 config");
    let get = |key: &str| {
        config
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("config.txt missing {key}"))
            .trim()
    };
    let runs: usize = get("runs").parse().expect("runs");
    let warmup: usize = get("warmup").parse().expect("warmup");
    let campaign = get("campaign");
    let forge = get("forge");
    assert!(matches!(forge, "none" | "role-swap"), "invalid forge mode");
    let mut code = format!(
        "const RUNS: usize = {runs};\nconst WARMUP: usize = {warmup};\n\
         const CAMPAIGN: &str = {campaign:?};\nconst FORGE: &str = {forge:?};\n"
    );
    for (name, file, len) in [
        ("R_KEY", "r.key", 32),
        ("OWNER_PUB", "owner.pub", 32),
        ("PEER_SECRET", "peer.secret", 40),
    ] {
        let bytes = read(file);
        assert_eq!(bytes.len(), len, "{file} length");
        code.push_str(&format!("const {name}: [u8; {len}] = {bytes:?};\n"));
    }
    for (name, file) in [
        ("CRED_R", "cred_r.bin"),
        ("POLICY", "gw.policy"),
        ("DEV_RECORD", "dev.record"),
    ] {
        code.push_str(&format!("const {name}: &[u8] = &{:?};\n", read(file)));
    }
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("responder_config.rs"),
        code,
    )
    .unwrap();
}
