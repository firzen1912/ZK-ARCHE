//! Zigbee network parameters come from ~/.config/zkarche/zigbee.env (ZIGBEE_NETWORK_KEY = 32 hex digits;
//! secret, never printed or copied), shared by node and device builds.
#[path = "../radio154-common/netcfg.rs"]
mod netcfg;

fn main() {
    embuild::espidf::sysenv::output();
    netcfg::zigbee_env();
}
