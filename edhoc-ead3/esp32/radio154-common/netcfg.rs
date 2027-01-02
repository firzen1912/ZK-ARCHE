// Build-time network secrets for the 802.15.4 logins (included by build.rs of the Thread/Zigbee crates).
// Reads ~/.config/zkarche/{thread,zigbee}.env and writes the binary values into OUT_DIR; never prints them.
use std::{env, fs, path::PathBuf};

fn field(input: &str, name: &str, n: usize, file: &str) -> Vec<u8> {
    let value = input
        .lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == name)
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default();
    if value.len() != 2 * n || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        panic!("{file} needs {name} with {} hex digits", 2 * n);
    }
    (0..n).map(|i| u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn read_env(file: &str) -> String {
    println!("cargo:rerun-if-env-changed=HOME");
    let path = PathBuf::from(env::var_os("HOME").expect("HOME")).join(".config/zkarche").join(file);
    println!("cargo:rerun-if-changed={}", path.display());
    fs::read_to_string(&path).unwrap_or_else(|_| panic!("missing ~/.config/zkarche/{file}"))
}

#[allow(dead_code)]
pub fn thread_env() {
    let data = read_env("thread.env");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out.join("thread_key.bin"), field(&data, "THREAD_NETWORK_KEY", 16, "thread.env")).unwrap();
    fs::write(out.join("thread_ext_panid.bin"), field(&data, "THREAD_EXT_PANID", 8, "thread.env")).unwrap();
}

#[allow(dead_code)]
pub fn zigbee_env() {
    let data = read_env("zigbee.env");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out.join("zigbee_key.bin"), field(&data, "ZIGBEE_NETWORK_KEY", 16, "zigbee.env")).unwrap();
}
