use super::{choose_total, exit_rtt, https_rtt, ingress_rtt, State, TotalMethod, DEADLINE};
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

#[test]
#[ignore = "requires an active legacy XTCP visitor with its checked client config"]
fn measure_legacy_xtcp_https_fallback() {
    let config = required_path("AIFREE_LEGACY_LAB_CONFIG");
    let fingerprint = env::var("AIFREE_LEGACY_LAB_FINGERPRINT").expect("AIFREE_LEGACY_LAB_FINGERPRINT is required");
    let singbox = required_path("AIFREE_LEGACY_LAB_SINGBOX");
    let value = https_rtt(&config, &fingerprint, &singbox).expect("measure active legacy HTTPS path");
    println!("LEGACY_HTTPS_RTT_MS {}", value.as_secs_f64() * 1000.0);
    assert!(value > Duration::ZERO && value <= DEADLINE);
}

#[test]
fn total_selection_skips_exit_probe_when_unsupported() {
    let (reading, method) = choose_total(
        false,
        || panic!("unsupported controller must not run the exit probe"),
        || Ok(Duration::from_millis(12)),
    );
    assert_eq!(reading.state, State::Ok);
    assert!(matches!(method, TotalMethod::Https));
}

#[test]
fn total_selection_prefers_dedicated_exit_and_falls_back_on_failure() {
    let (_, method) = choose_total(true, || Ok(Duration::from_millis(4)), || panic!("fallback"));
    assert!(matches!(method, TotalMethod::Exit));
    let (reading, method) = choose_total(
        true,
        || Err(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        || Err(std::io::Error::from(std::io::ErrorKind::TimedOut)),
    );
    assert_eq!(reading.state, State::Timeout);
    assert!(matches!(method, TotalMethod::Https));
}

#[test]
fn https_requires_complete_successful_headers_on_the_warmed_stream() {
    use std::io::Cursor;
    assert!(super::head_response(&mut Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n")).is_ok());
    for input in [
        b"HTTP/1.1 404 Not Found\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 2000 Unexpected\r\n\r\n",
    ] {
        assert!(super::head_response(&mut Cursor::new(input)).is_err());
    }
    let long = format!("HTTP/1.1 200 OK\r\nField: {}\r\n\r\n", "x".repeat(16384));
    assert!(super::head_response(&mut Cursor::new(long)).is_err());
}

#[test]
fn old_controller_capabilities_are_rechecked_after_upgrade_or_sign_in() {
    use super::Capability;
    use std::time::Instant;
    let mut entry = Capability {
        session: "first".into(),
        supported: false,
        checked: Instant::now(),
    };
    assert!(!entry.needs_refresh("first"));
    assert!(entry.needs_refresh("second"));
    entry.checked -= Duration::from_secs(601);
    assert!(entry.needs_refresh("first"));
}
