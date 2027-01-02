//! Thread network parameters come from ~/.config/zkarche/thread.env (THREAD_NETWORK_KEY = 32 hex digits,
//! THREAD_EXT_PANID = 16 hex digits; secret, never printed or copied), shared by node and device builds.
#[path = "../radio154-common/netcfg.rs"]
mod netcfg;

fn main() {
    embuild::espidf::sysenv::output();
    netcfg::thread_env();
}
