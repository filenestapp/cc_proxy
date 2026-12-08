use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

#[test]
fn doctor_checks_an_unsigned_in_host_without_creating_state_or_reporting_proxy_values() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let account = tempfile::tempdir().unwrap();
    let state = account.path().join("absent");
    let endpoint = std::thread::spawn(move || {
        let (socket, _) = server.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut stream = BufReader::new(socket);
        let mut line = String::new();
        stream.read_line(&mut line).unwrap();
        assert!(line.starts_with("GET /healthz "));
        loop {
            line.clear();
            if stream.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let result = Command::new(env!("CARGO_BIN_EXE_aifree"))
        .arg("--state-dir")
        .arg(&state)
        .args(["doctor", "--server", &url, "--json"])
        .env(
            "HTTP_PROXY",
            "http://fixture:must-not-be-reported@127.0.0.1:9",
        )
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    endpoint.join().unwrap();
    assert!(!state.exists());
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(!output.contains("must-not-be-reported"));
    let report: serde_json::Value = serde_json::from_str(&output).unwrap();
    let checks = report["checks"].as_array().unwrap();
    assert!(checks
        .iter()
        .any(|row| row["name"] == "control_plane" && row["outcome"] == "pass"));
    assert!(checks
        .iter()
        .any(|row| row["name"] == "session" && row["outcome"] == "skipped"));
}
