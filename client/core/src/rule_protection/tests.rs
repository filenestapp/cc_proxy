use super::engine::{free_port, policy_config, rule_files, transport_config, Ports};
use crate::runtime::{self, Resolver};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn process(binary: &Path, directory: &Path, label: &str, config: &Value) -> TestChild {
    let file = directory.join(format!("{label}.json"));
    fs::write(&file, serde_json::to_vec(config).unwrap()).unwrap();
    let check = Command::new(binary)
        .args(["check", "-c"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{label}: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let mut child = Command::new(binary)
        .args(["run", "-c", "stdin", "-D"])
        .arg(directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), config).unwrap();
    TestChild(child)
}

struct TestChild(Child);

impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn fixture_origin() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut bytes = [0; 4];
                while conn.read_exact(&mut bytes).is_ok() {
                    if conn.write_all(&bytes).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

// Every name resolves to the same echo target in this fixture. An incorrect direct fallback
// for a blocked domain will therefore be observable as a successful application exchange.
fn fixture_dns() -> u16 {
    let listener = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut packet = [0; 512];
        while let Ok((n, peer)) = listener.recv_from(&mut packet) {
            if n < 16 {
                continue;
            }
            let mut answer = packet[..n].to_vec();
            answer[2..4].copy_from_slice(&[0x81, 0x80]);
            answer[6..8].copy_from_slice(&[0, 1]);
            answer.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
            let _ = listener.send_to(&answer, peer);
        }
    });
    port
}

fn dns_question(
    address: SocketAddr,
    name: &str,
    query_type: u16,
) -> std::io::Result<Option<Ipv4Addr>> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(address)?;
    socket.set_read_timeout(Some(Duration::from_millis(350)))?;
    let mut bytes = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for part in name.split('.') {
        bytes.push(part.len() as u8);
        bytes.extend_from_slice(part.as_bytes());
    }
    bytes.push(0);
    bytes.extend(query_type.to_be_bytes());
    bytes.extend([0, 1]);
    socket.send(&bytes)?;
    let mut response = [0; 512];
    let count = socket.recv(&mut response)?;
    if count < 16 || response[3] & 0x0f != 0 {
        return Err(std::io::Error::other("invalid DNS reply"));
    }
    match response[6..8] {
        [0, 0] => Ok(None),
        [0, 1] if query_type == 1 => Ok(Some(Ipv4Addr::from(
            <[u8; 4]>::try_from(&response[count - 4..count]).unwrap(),
        ))),
        _ => Err(std::io::Error::other("unexpected answers in DNS reply")),
    }
}

fn connect(port: u16, name: &str, target: u16) -> std::io::Result<TcpStream> {
    let address = ([127, 0, 0, 1], port).into();
    let mut socket = TcpStream::connect_timeout(&address, Duration::from_millis(350))?;
    socket.set_read_timeout(Some(Duration::from_millis(350)))?;
    socket.write_all(&[5, 1, 0])?;
    let mut greeting = [0; 2];
    socket.read_exact(&mut greeting)?;
    if greeting != [5, 0] {
        return Err(std::io::Error::other("invalid SOCKS handshake"));
    }
    let mut request = vec![5, 1, 0];
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        request.push(1);
        request.extend(ip.octets());
    } else {
        request.extend([3, name.len() as u8]);
        request.extend_from_slice(name.as_bytes());
    }
    request.extend_from_slice(&target.to_be_bytes());
    socket.write_all(&request)?;
    let mut reply = [0; 4];
    socket.read_exact(&mut reply)?;
    if reply[0..2] != [5, 0] {
        return Err(std::io::Error::other("SOCKS refused the destination"));
    }
    let address_length = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut length = [0; 1];
            socket.read_exact(&mut length)?;
            usize::from(length[0])
        }
        _ => return Err(std::io::Error::other("invalid SOCKS reply")),
    };
    socket.read_exact(&mut vec![0; address_length + 2])?;
    exchange(&mut socket)?;
    Ok(socket)
}

fn exchange(socket: &mut TcpStream) -> std::io::Result<()> {
    socket.write_all(b"ping")?;
    let mut echo = [0; 4];
    socket.read_exact(&mut echo)?;
    if &echo != b"ping" {
        return Err(std::io::Error::other("wrong reply"));
    }
    Ok(())
}

fn until(mut ready: impl FnMut() -> bool, message: &str) {
    let until = Instant::now() + Duration::from_secs(8);
    while !ready() {
        assert!(Instant::now() < until, "{message}");
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn native_rule_guard_retains_fake_ip_when_the_transport_crashes() {
    let Some(binary) = std::env::var_os("AIFREE_TEST_SING_BOX").map(PathBuf::from) else {
        eprintln!("Set AIFREE_TEST_SING_BOX to exercise the native rule guard.");
        return;
    };
    exercise(&binary, false);
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
#[ignore = "requires an isolated host and administrator access to the TUN"]
fn native_tun_retains_fake_ip_when_the_transport_crashes() {
    if std::env::var_os("AIFREE_TEST_REAL_TUN").is_none() {
        eprintln!("Set AIFREE_TEST_REAL_TUN only on an isolated privileged test host.");
        return;
    }
    let binary = PathBuf::from(std::env::var_os("AIFREE_TEST_SING_BOX").unwrap());
    exercise(&binary, true);
}

#[cfg(windows)]
#[test]
#[ignore = "requires an isolated Windows host and administrator access to the TUN"]
fn native_windows_tun_keeps_unmatched_https_direct() {
    if std::env::var_os("AIFREE_TEST_REAL_TUN").is_none() {
        return;
    }
    let binary = PathBuf::from(std::env::var_os("AIFREE_TEST_SING_BOX").unwrap());
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    let mut spec = runtime::extract(
        &serde_json::from_str(include_str!("../../tests/fixtures/app-domains.json")).unwrap(),
    )
    .unwrap();
    spec.domains = vec!["protected.example.test".into()];
    spec.exact_domains.clear();
    spec.resolver = Resolver::Dhcp;
    for (name, rules) in rule_files(&spec) {
        fs::write(dir.join(name), serde_json::to_vec(&rules).unwrap()).unwrap();
    }
    let ports = Ports::new().unwrap();
    assert_eq!(
        transport_config(&spec, &ports)["dns"]["servers"][0]["type"],
        "local"
    );
    let configs = [
        ("client", runtime::render_for_host(&spec, None)),
        ("rule-guard", policy_config(&spec, dir, &ports, None)),
    ];
    let dns = (crate::sysdns::TUN_DNS.parse::<Ipv4Addr>().unwrap(), 53).into();
    for (mode, config) in configs {
        assert_eq!(config["dns"]["servers"][1]["type"], "local");
        assert_eq!(config["route"]["final"], "direct");
        // The client points at a fixture endpoint and the guard's proxy is blocked.
        // Success against the public URLs therefore exercises the physical direct path.
        let _tunnel = process(&binary, dir, mode, &config);
        until(
            || {
                matches!(dns_question(dns, "protected.example.test", 1), Ok(Some(ip)) if
                matches!(ip.octets(), [198, 18..=19, ..]))
            },
            "the TUN did not return Fake-IP for the protected domain",
        );

        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", r#"
$ErrorActionPreference = 'Stop'
foreach ($url in 'https://app.aifree.sg/account', 'https://downloads.aifree.sg/desktop/stable.json', 'https://example.com/') {
    $name = ([uri]$url).DnsSafeHost
    $records = Resolve-DnsName -Server '172.19.0.2' -Name $name -Type A -DnsOnly -NoHostsFile -QuickTimeout
    $addresses = @($records | Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress)
    if (!$addresses.Count -or ($addresses -match '^198\.(18|19)\.')) {
        throw "No direct DNS address for $name"
    }
    $status = & curl.exe -q --ipv4 --noproxy '*' --connect-timeout 5 --max-time 12 -fsS -o NUL -w '%{http_code}' $url
    if ($LASTEXITCODE -ne 0 -or $status -ne '200') {
        throw "Direct HTTPS failed for $name (HTTP $status)"
    }
    "$name $($addresses -join ', ') HTTP $status"
}
"#])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{mode} direct traffic through the TUN failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        println!("{mode}: {}", String::from_utf8_lossy(&output.stdout));
    }
}

fn exercise(binary: &Path, real_tun: bool) {
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    let mut spec = runtime::extract(
        &serde_json::from_str(include_str!("../../tests/fixtures/app-domains.json")).unwrap(),
    )
    .unwrap();
    spec.domains = vec!["protected.example.test".into()];
    spec.exact_domains.clear();
    spec.resolver = Resolver::Udp("127.0.0.1".parse().unwrap());
    for (name, rules) in rule_files(&spec) {
        fs::write(dir.join(name), serde_json::to_vec(&rules).unwrap()).unwrap();
    }

    let origin = fixture_origin();
    let resolver = fixture_dns();
    let proxy = free_port().unwrap();
    let ports = Ports::new().unwrap();
    let mut guard = policy_config(&spec, dir, &ports, None);
    let dns = if real_tun {
        // Scope real OS routing to the benchmark range and the fixture DNS address on the CI host.
        let tun = &mut guard["inbounds"][0];
        tun["route_address"] = json!([runtime::FAKEIP_RANGE, "172.19.0.0/30"]);
        #[cfg(target_os = "macos")]
        {
            // Both addresses would normally use the test TUN. Exclude just one host.
            tun["route_address"]
                .as_array_mut()
                .unwrap()
                .push(json!("1.2.3.4/31"));
            crate::native_peers::Policy::from_config(&json!({
                "aifree_native_peers": {"addresses":["1.2.3.4"], "prefer_uu":true}
            })).unwrap().apply(&mut guard);
        }
        guard["log"]["level"] = "info".into();
        (crate::sysdns::TUN_DNS.parse::<Ipv4Addr>().unwrap(), 53).into()
    } else {
        // The fixture sends UDP queries. A free TCP port can be reserved for UDP on Windows.
        let dns_port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        guard["inbounds"] = json!([
            {"type":"mixed","listen":"127.0.0.1","listen_port":proxy,"tag":"test-client"},
            {"type":"direct","listen":"127.0.0.1","listen_port":dns_port,"network":"udp","tag":"test-dns"}
        ]);
        guard["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"inbound":"test-dns","action":"hijack-dns"}));
        (Ipv4Addr::LOCALHOST, dns_port).into()
    };
    guard["dns"]["servers"][1]["server_port"] = resolver.into();
    let transport_config = transport_config(&spec, &ports);
    assert_eq!(transport_config["outbounds"].as_array().unwrap().len(), 1);
    assert_eq!(transport_config["outbounds"][0]["type"], "vless");
    // The fixture exit uses a local echo server. Keep the actual listener and credentials.
    let _guard = process(binary, dir, "policy", &guard);
    until(
        || ports.route(false).is_ok(),
        "guard did not expose its control socket",
    );

    let backend = json!({
        "inbounds":transport_config["inbounds"],
        "outbounds":[{"type":"direct","tag":"origin"}],
        "dns":{"servers":[{"type":"udp","tag":"fixture-dns","server":"127.0.0.1","server_port":resolver}]},
        "route":{"default_domain_resolver":"fixture-dns"}
    });
    let mut transport = process(binary, dir, "transport", &backend);
    let protected = "protected.example.test";
    let ordinary = "ordinary.example.test";
    let connect_to = |name: &str| {
        if !real_tun {
            return connect(proxy, name, origin);
        }
        let ip = match name.parse::<Ipv4Addr>() {
            Ok(ip) => ip,
            Err(_) => dns_question(dns, name, 1)?
                .ok_or_else(|| std::io::Error::other("missing DNS address"))?,
        };
        let mut socket = TcpStream::connect_timeout(&(ip, origin).into(), Duration::from_secs(1))?;
        socket.set_read_timeout(Some(Duration::from_secs(1)))?;
        exchange(&mut socket)?;
        Ok(socket)
    };
    until(
        || dns_question(dns, protected, 1).is_ok(),
        "protected DNS did not start",
    );
    #[cfg(target_os = "macos")]
    if real_tun {
        let route_interface = |host: &str| {
            let route = Command::new("/sbin/route")
                .args(["-n", "get", host])
                .output()
                .unwrap();
            assert!(route.status.success());
            String::from_utf8(route.stdout)
                .unwrap()
                .lines()
                .find_map(|line| line.trim().strip_prefix("interface: "))
                .unwrap()
                .to_owned()
        };
        let tunnel = route_interface(crate::sysdns::TUN_DNS);
        assert!(tunnel.starts_with("utun"));
        assert_eq!(route_interface("1.2.3.5"), tunnel);
        assert_ne!(route_interface("1.2.3.4"), tunnel);
    }
    let mut direct = connect_to(ordinary).unwrap();
    let fake_ip = dns_question(dns, protected, 1).unwrap().unwrap();
    let fake_target = fake_ip.to_string();
    assert!(matches!(fake_ip.octets(), [198, 18..=19, ..]));
    assert_eq!(dns_question(dns, protected, 28).unwrap(), None);
    assert_eq!(
        dns_question(dns, ordinary, 1).unwrap(),
        Some(Ipv4Addr::LOCALHOST)
    );
    assert!(
        connect_to(protected).is_err(),
        "an unverified exit was used"
    );

    ports.route(true).unwrap();
    until(
        || connect_to(protected).is_ok(),
        "verified transport stayed blocked",
    );
    connect_to(&fake_target).expect("the fake address should use the verified transport");
    transport.0.kill().unwrap();
    transport.0.wait().unwrap();

    assert!(
        connect_to(protected).is_err(),
        "fell back to the physical route"
    );
    assert_eq!(
        dns_question(dns, protected, 1).unwrap(),
        Some(fake_ip),
        "protected DNS changed during the crash"
    );
    assert!(
        connect_to(&fake_target).is_err(),
        "a cached fake address escaped during the crash"
    );
    let new_protected = "new.protected.example.test";
    let fresh_fake = dns_question(dns, new_protected, 1).unwrap().unwrap();
    assert!(matches!(fresh_fake.octets(), [198, 18..=19, ..]));
    assert!(
        connect_to(new_protected).is_err(),
        "a new protected name escaped during the crash"
    );
    let new_ordinary = "new-ordinary.example.test";
    assert_eq!(
        dns_question(dns, new_ordinary, 1).unwrap(),
        Some(Ipv4Addr::LOCALHOST)
    );
    exchange(&mut direct).expect("an ordinary flow should survive the transport crash");
    connect_to(new_ordinary).expect("ordinary new connections still work");

    ports.route(false).unwrap();
    transport = process(binary, dir, "transport-recovered", &backend);
    assert!(
        connect_to(protected).is_err(),
        "recovered transport opened before verification"
    );
    ports.route(true).unwrap();
    until(
        || connect_to(protected).is_ok(),
        "verified recovered exit did not unlock",
    );
    exchange(&mut direct).expect("ordinary flow should survive recovery");
    connect_to(&fake_target).expect("the cached fake address should work after recovery");
    drop(transport);
}
