#[path = "../../radio154-common/netcfg.rs"]
mod netcfg;

fn main() {
    embuild::espidf::sysenv::output();
    netcfg::zigbee_env();
}
