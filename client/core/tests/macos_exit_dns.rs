//! Run only on a disposable Mac with 172.19.0.2 aliased to lo0 by the test runner.
#![cfg(target_os = "macos")]

use ccproxy_core::sysdns::{exit_resolver, TUN_DNS};
use std::net::UdpSocket;
use std::process::Command;
use std::time::{Duration, Instant};

fn default_uses_exit() -> bool {
    let out = Command::new("/usr/sbin/scutil").arg("--dns").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let default = text.split("resolver #").nth(1).unwrap_or("");
    default.contains(&format!("nameserver[0] : {TUN_DNS}"))
}

fn wait_for_default(enabled: bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while default_uses_exit() != enabled {
        assert!(Instant::now() < deadline, "default resolver did not reach expected state: {enabled}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn resolve(name: &str) -> String {
    let out = Command::new("/usr/bin/dscacheutil").args(["-q", "host", "-a", "name", name]).output().unwrap();
    String::from_utf8(out.stdout).unwrap()
}

#[test]
#[ignore = "requires the disposable macOS DNS integration runner"]
fn system_queries_use_exit_dns_and_the_original_resolver_returns_on_disconnect() {
    assert_eq!(std::env::var("AIFREE_DISPOSABLE_DNS_TEST").as_deref(), Ok("1"));
    assert!(!default_uses_exit());
    let listener = UdpSocket::bind((TUN_DNS, 53)).unwrap();
    std::thread::spawn(move || {
        let mut packet = [0u8; 4096];
        loop {
            let (len, peer) = listener.recv_from(&mut packet).unwrap();
            let mut end = 12;
            while end < len && packet[end] != 0 {
                end += 1 + usize::from(packet[end]);
            }
            if end + 5 > len { continue; }
            let q = &packet[12..end + 5];
            let failure = q.windows(6).any(|s| s == b"failed");
            let a_record = !failure && packet[end + 1..end + 3] == [0, 1];
            let mut answer = packet[..2].to_vec();
            answer.extend([0x81, if failure { 0x82 } else { 0x80 }, 0, 1, 0, u8::from(a_record), 0, 0, 0, 0]);
            answer.extend(q);
            if a_record { answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 203, 0, 113, 53]); }
            listener.send_to(&answer, peer).unwrap();
        }
    });
    let guard = ccproxy_core::macos_dns::Guard::install("lo0").unwrap();
    let store = exit_resolver().unwrap();
    wait_for_default(true);
    assert!(resolve("aifree-dns-ci-ok.example.com.").contains("203.0.113.53"));
    assert!(!resolve("aifree-dns-ci-failed.example.com.").contains("ip_address:"));
    drop(store);
    wait_for_default(false);
    drop(guard);
}
