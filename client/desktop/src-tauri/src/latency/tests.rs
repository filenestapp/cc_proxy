use super::{exit_rtt, ingress_rtt, DEADLINE};
use ccproxy_core::visitor::RelayTarget;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

fn required_path(name: &str) -> PathBuf {
    PathBuf::from(env::var(name).unwrap_or_else(|_| panic!("{name} is required")))
}

#[test]
#[ignore = "requires the isolated native relay and sing-box lab"]
fn measure_native_lab_path() {
    let config = required_path("AIFREE_NATIVE_LAB_CONFIG");
    let fingerprint = env::var("AIFREE_NATIVE_LAB_FINGERPRINT").expect("AIFREE_NATIVE_LAB_FINGERPRINT is required");
    let singbox = required_path("AIFREE_NATIVE_LAB_SINGBOX");
    let ca = required_path("AIFREE_NATIVE_LAB_CA");
    let ingress_port = env::var("AIFREE_NATIVE_LAB_INGRESS_PORT")
        .expect("AIFREE_NATIVE_LAB_INGRESS_PORT is required")
        .parse()
        .expect("AIFREE_NATIVE_LAB_INGRESS_PORT must be a TCP port");

    assert!(config.is_file(), "lab client configuration is missing");
    assert!(singbox.is_file(), "lab sing-box binary is missing");
    assert!(ca.is_file(), "lab frps CA file is missing");
    assert!(!fs::read(&config).expect("read lab client configuration").is_empty());

    let relay = RelayTarget {
        route_id: 1,
        revision: 1,
        name: "native-lab".into(),
        region: None,
        server_addr: "127.0.0.1".into(),
        server_port: ingress_port,
        tls_server_name: "frps".into(),
    };
    let exit = exit_rtt(&config, &fingerprint, &singbox).expect("measure active exit path");
    let ingress = ingress_rtt(&relay, &ca).expect("measure authenticated relay ingress");
    println!(
        "NATIVE_RTT {} {}",
        exit.as_secs_f64() * 1000.0,
        ingress.as_secs_f64() * 1000.0
    );
    for (name, value) in [("exit", exit), ("ingress", ingress)] {
        assert!(value > Duration::ZERO, "{name} RTT must be positive");
        assert!(value <= DEADLINE, "{name} RTT exceeded the measurement deadline");
    }
}
