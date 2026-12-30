use std::{env, fs, path::PathBuf};
use zk_mesh::credential::{DeviceId, DeviceType, Issuer, NetworkId, Period};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let device = env::var("CARGO_CFG_TARGET_OS").unwrap() == "espidf";
    if device {
        embuild::espidf::sysenv::output();
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("fixture.json");
    if !device {
        println!("cargo:rerun-if-env-changed=BBS_TEST_FIXTURE");
        if let Some(path) = env::var_os("BBS_TEST_FIXTURE") {
            println!("cargo:rerun-if-changed={}", path.to_string_lossy());
            fs::copy(path, out).unwrap();
            return;
        }
    }
    let issuer = Issuer::generate();
    let (cred, _) = issuer
        .issue(
            DeviceId([7; 16]),
            DeviceType(1),
            NetworkId([3; 16]),
            Period(42),
        )
        .unwrap();
    fs::write(out, serde_json::to_vec(&(cred, issuer.public())).unwrap()).unwrap();
}
