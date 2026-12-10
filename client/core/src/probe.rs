//! Unprivileged probes through a specific verified outbound.

use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::Value;
use std::io::{self, BufRead, Read, Seek, Write};
use std::net::Ipv4Addr;
#[cfg(windows)]
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

pub mod stun;

pub const TRACE_URL: &str = "https://aifree.sg/cdn-cgi/trace";
pub const DEADLINE: Duration = Duration::from_secs(5);
// Starting the helper and warming the exit connection have their own budget.
pub const EXIT_SETUP_BUDGET: Duration = Duration::from_secs(12);
const QUESTION: &[u8] = b"\x03rtt\x06aifree\x07invalid\x00\x00\x01\x00\x01";
const HTTPS_HOST: &str = "aifree.sg";
const HTTPS_PATH: &str = "/robots.txt";
const EXIT_PING_COUNT: usize = 10;
const EXIT_PING_BUDGET: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TotalMethod {
    Exit,
    Https,
}

#[cfg(windows)]
mod windows;

#[cfg(windows)]
type ProbeStream = TcpStream;

#[cfg(not(windows))]
struct ProbeStream {
    input: std::process::ChildStdin,
    output: std::process::ChildStdout,
}
#[cfg(not(windows))]
impl Read for ProbeStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.output.read(bytes)
    }
}
#[cfg(not(windows))]
impl Write for ProbeStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.input.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.input.flush()
    }
}

enum ProbeEvent<T> {
    Warm(Duration),
    Finished(io::Result<T>),
}

/// Both probe modes reap the helper on timeout and forward only the given destination.
fn via_config<T: Send>(
    config: Value,
    binary: &Path,
    destination: &str,
    setup_budget: Duration,
    probe: impl FnOnce(ProbeStream, &mpsc::Sender<ProbeEvent<T>>) -> io::Result<T> + Send,
) -> io::Result<T> {
    let setup_end = Instant::now() + setup_budget;

    #[cfg(windows)]
    let scratch = tempfile::tempdir()?;
    #[cfg(windows)]
    let (mut child, connection) =
        windows::start(binary, config, destination, scratch.path(), setup_end)?;

    #[cfg(not(windows))]
    let mut file = tempfile::NamedTempFile::new()?;
    #[cfg(not(windows))]
    let (mut child, connection) = {
        serde_json::to_writer(file.as_file_mut(), &config)?;
        file.flush()?;
        let mut child = Command::new(binary)
            .arg("-c")
            .arg(file.path())
            .args(["tools", "connect", "--outbound", "egress", destination])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let connection = ProbeStream {
            input: child.stdin.take().expect("piped stdin"),
            output: child.stdout.take().expect("piped stdout"),
        };
        (child, connection)
    };
    std::thread::scope(|scope| {
        let (send, receive) = mpsc::channel();
        scope.spawn(move || {
            let result = probe(connection, &send);
            let _ = send.send(ProbeEvent::Finished(result));
        });
        let wait = |budget| {
            receive.recv_timeout(budget).map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => io::Error::from(io::ErrorKind::TimedOut),
                mpsc::RecvTimeoutError::Disconnected => invalid(),
            })
        };
        let result = match remaining(setup_end).and_then(wait) {
            Ok(ProbeEvent::Finished(result)) => result,
            Ok(ProbeEvent::Warm(budget)) => match wait(budget) {
                Ok(ProbeEvent::Finished(result)) => result,
                Ok(ProbeEvent::Warm(_)) => Err(invalid()),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        let _ = child.kill();
        let _ = child.wait();
        result
    })
}

/// Run a probe against the Windows helper's one-destination loopback listener.
#[cfg(windows)]
pub fn via_exit_listener<T: Send>(
    config: Value,
    binary: &Path,
    destination: &str,
    probe: impl FnOnce(std::net::SocketAddr) -> io::Result<T> + Send,
) -> io::Result<T> {
    via_config(config, binary, destination, EXIT_SETUP_BUDGET, |stream, _| {
        let listener = stream.peer_addr()?;
        drop(stream);
        probe(listener)
    })
}

fn response_status(reader: &mut impl BufRead) -> io::Result<u16> {
    let mut remaining = 16 * 1024;
    let mut line = Vec::new();
    let mut status = None;
    while remaining > 0 {
        line.clear();
        let count = reader.take(remaining).read_until(b'\n', &mut line)?;
        if count == 0 || !line.ends_with(b"\r\n") {
            return Err(invalid());
        }
        remaining -= count as u64;
        if status.is_none() {
            let mut words = line[..line.len() - 2].split(|byte| *byte == b' ');
            if words.next() != Some(b"HTTP/1.1".as_slice()) {
                return Err(invalid());
            }
            let code = words
                .next()
                .filter(|value| value.len() == 3)
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|code| (200..=599).contains(code))
                .ok_or_else(invalid)?;
            status = Some(code);
        } else if line == b"\r\n" {
            return status.ok_or_else(invalid);
        }
    }
    Err(invalid())
}

fn head_response(reader: &mut impl BufRead) -> io::Result<()> {
    if response_status(reader)? == 200 {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn tls_stream(
    host: &'static str,
    transport: ProbeStream,
) -> io::Result<io::BufReader<rustls::StreamOwned<rustls::ClientConnection, ProbeStream>>> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| invalid())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server = ServerName::try_from(host).map_err(|_| invalid())?;
    let tls = rustls::ClientConnection::new(Arc::new(config), server).map_err(|_| invalid())?;
    Ok(io::BufReader::new(rustls::StreamOwned::new(tls, transport)))
}

pub fn https_path(config: Value, binary: &Path) -> io::Result<Duration> {
    via_config(
        config,
        binary,
        "aifree.sg:443",
        EXIT_SETUP_BUDGET,
        |transport, send| {
            let mut stream = tls_stream(HTTPS_HOST, transport)?;
            let request = format!("HEAD {HTTPS_PATH} HTTP/1.1\r\nHost: {HTTPS_HOST}\r\nUser-Agent: aifree/{}\r\nConnection: keep-alive\r\n\r\n", env!("CARGO_PKG_VERSION"));
            let mut round_trip = || {
                let start = Instant::now();
                stream.get_mut().write_all(request.as_bytes())?;
                stream.get_mut().flush()?;
                head_response(&mut stream)?;
                Ok(start.elapsed())
            };
            round_trip()?; // Warm the path before the timed request.
            send.send(ProbeEvent::Warm(DEADLINE)).map_err(|_| invalid())?;
            round_trip()
        },
    )
}

pub fn compare_path(config: Value, binary: &Path, method: TotalMethod) -> io::Result<Duration> {
    match method {
        TotalMethod::Exit => exit_path(config, binary),
        TotalMethod::Https => https_path(config, binary),
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid probe response")
}
fn remaining(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

fn exchange(connection: &mut (impl Read + Write)) -> io::Result<Duration> {
    let mut id = [0; 2];
    getrandom::fill(&mut id).map_err(|_| invalid())?;
    let mut query = vec![
        0,
        (12 + QUESTION.len()) as u8,
        id[0],
        id[1],
        1,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    query.extend_from_slice(QUESTION);
    let start = Instant::now();
    connection.write_all(&query)?;
    connection.flush()?;
    let mut size = [0; 2];
    connection.read_exact(&mut size)?;
    let size = u16::from_be_bytes(size) as usize;
    if !(12 + QUESTION.len() + 14..=512).contains(&size) {
        return Err(invalid());
    }
    let mut response = vec![0; size];
    connection.read_exact(&mut response)?;
    let elapsed = start.elapsed();
    let rr = &response[size - 14..];
    if response[..2] != id
        || response[2] & 0x82 != 0x80
        || response[3] & 15 != 0
        || response[4..12] != [0, 1, 0, 1, 0, 0, 0, 0]
        || &response[12..12 + QUESTION.len()] != QUESTION
        || rr[..4] != [0, 1, 0, 1]
        || rr[8..] != [0, 4, 192, 0, 2, 42]
    {
        return Err(invalid());
    }
    Ok(elapsed)
}

fn trimmed_exit_ping(mut samples: [Duration; EXIT_PING_COUNT]) -> Duration {
    samples.sort_unstable();
    let total = samples[1..EXIT_PING_COUNT - 1].iter().sum::<Duration>();
    total / (EXIT_PING_COUNT - 2) as u32
}

// Establish the VLESS path, then time ten authenticated echo replies on that stream.
pub fn exit_path(config: Value, binary: &Path) -> io::Result<Duration> {
    via_config(
        config,
        binary,
        "192.0.2.254:53053",
        EXIT_SETUP_BUDGET,
        |mut transport, send| {
            exchange(&mut transport)?;
            send.send(ProbeEvent::Warm(EXIT_PING_BUDGET)).map_err(|_| invalid())?;
            let mut samples = [Duration::ZERO; EXIT_PING_COUNT];
            for sample in &mut samples {
                *sample = exchange(&mut transport)?;
            }
            Ok(trimmed_exit_ping(samples))
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchFailure {
    Setup,
    ConnectTimeout,
    ReadReset,
    Timeout,
    RequestFailed,
    InvalidResponse,
}

fn fetch_failure(stderr: &str) -> FetchFailure {
    let message = stderr.to_ascii_lowercase();
    if message.contains("dial tcp") && (message.contains("timeout") || message.contains("timed out")) {
        FetchFailure::ConnectTimeout
    } else if message.contains("read tcp") && message.contains("connection reset by peer") {
        FetchFailure::ReadReset
    } else {
        FetchFailure::RequestFailed
    }
}

pub fn fetch_text(
    binary: &Path,
    probe: &serde_json::Value,
    outbound: &str,
    url: &str,
    timeout: Duration,
) -> Option<String> {
    fetch_text_result(binary, probe, outbound, url, timeout).ok()
}

/// Report a fixed failure category without retaining helper logs or addresses.
pub fn fetch_text_result(
    binary: &Path,
    probe: &serde_json::Value,
    outbound: &str,
    url: &str,
    timeout: Duration,
) -> Result<String, FetchFailure> {
    let mut stderr = tempfile::tempfile().map_err(|_| FetchFailure::Setup)?;
    let child_stderr = stderr.try_clone().map_err(|_| FetchFailure::Setup)?;
    let mut command = Command::new(binary);
    command
        .args(["-c", "stdin", "tools", "fetch", "--outbound", outbound, url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(child_stderr));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command.spawn().map_err(|_| FetchFailure::Setup)?;
    let failure = if serde_json::to_writer(child.stdin.take().expect("piped stdin"), probe).is_ok() {
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => {
                    let mut body = String::new();
                    child
                        .stdout
                        .take()
                        .ok_or(FetchFailure::InvalidResponse)?
                        .take(2049)
                        .read_to_string(&mut body)
                        .map_err(|_| FetchFailure::InvalidResponse)?;
                    return (body.len() <= 2048).then_some(body).ok_or(FetchFailure::InvalidResponse);
                }
                Ok(Some(_)) => {
                    let mut diagnostic = Vec::new();
                    if stderr.rewind().and_then(|_| stderr.take(4096).read_to_end(&mut diagnostic)).is_err() {
                        return Err(FetchFailure::RequestFailed);
                    }
                    return Err(fetch_failure(&String::from_utf8_lossy(&diagnostic)));
                }
                Ok(None) if start.elapsed() < timeout => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Ok(None) => break FetchFailure::Timeout,
                Err(_) => break FetchFailure::RequestFailed,
            }
        }
    } else {
        FetchFailure::Setup
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(failure)
}

pub fn public_ipv4(reply: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = reply.trim().parse().ok()?;
    let reserved = matches!(
        ip.octets(),
        [0 | 224..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, ..] | [198, 18..=19, ..]
    );
    (!reserved
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation())
    .then_some(ip)
}

pub fn trace_ipv4(body: &str, host: &str) -> Option<Ipv4Addr> {
    let mut source = None;
    let mut address = None;
    for line in body.lines() {
        if let Some((key, value)) = line.split_once('=') {
            let field = match key {
                "h" => &mut source,
                "ip" => &mut address,
                _ => continue,
            };
            if field.replace(value).is_some() {
                return None;
            }
        }
    }
    (source == Some(host))
        .then(|| public_ipv4(address?))
        .flatten()
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    #[test]
    fn forwards_windows_requests_to_the_selected_probe_destination() {
        use super::{invalid, remaining, via_exit_listener, DEADLINE};
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpListener, TcpStream};
        use std::time::{Duration, Instant};

        let Some(binary) = std::env::var_os("AIFREE_TEST_SING_BOX") else {
            return;
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let destination = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let config = serde_json::json!({
            "outbounds": [{"type": "direct", "tag": "egress"}],
            "route": {"final": "egress"}
        });
        via_exit_listener(config, binary.as_ref(), &destination, |local| {
            let end = Instant::now() + DEADLINE;
            let mut request = TcpStream::connect_timeout(&local, remaining(end)?)?;
            request.write_all(b"ping request")?;
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_read_timeout(Some(remaining(end)?))?;
                        let mut bytes = [0; 12];
                        match stream.read_exact(&mut bytes) {
                            Ok(()) if &bytes == b"ping request" => break Ok(()),
                            // The readiness connection can reach the test endpoint before the request.
                            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => continue,
                            Ok(()) => break Err(invalid()),
                            Err(error) => break Err(error),
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(remaining(end)?.min(Duration::from_millis(20)));
                    }
                    Err(error) => break Err(error),
                }
            }
        }).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reports_safe_fetch_failures_without_returning_helper_text() {
        use super::{fetch_text_result, FetchFailure};
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        let scratch = tempfile::tempdir().unwrap();
        let helper = scratch.path().join("probe-helper");
        for (message, expected) in [
            ("dial tcp 192.0.2.1:443: i/o timeout", FetchFailure::ConnectTimeout),
            ("read tcp 192.0.2.1:443: connection reset by peer", FetchFailure::ReadReset),
            ("unclassified helper failure", FetchFailure::RequestFailed),
        ] {
            std::fs::write(&helper, format!("#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{message}' >&2\nexit 1\n")).unwrap();
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                fetch_text_result(&helper, &serde_json::json!({}), "egress", "https://example.test/", Duration::from_secs(2)),
                Err(expected),
            );
        }
    }

    #[test]
    fn https_requires_complete_successful_headers_on_the_warmed_stream() {
        use std::io::Cursor;
        assert!(super::head_response(&mut Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"
        ))
        .is_ok());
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
    fn parses_the_http_status_only_when_headers_are_complete() {
        use std::io::Cursor;
        assert_eq!(
            super::response_status(&mut Cursor::new(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
            ))
            .unwrap(),
            403
        );
        assert!(super::response_status(&mut Cursor::new(b"HTTP/1.1 403 Forbidden\r\n")).is_err());
    }

    #[test]
    fn exit_ping_averages_the_middle_eight_round_trips() {
        use std::time::Duration;
        let samples = [5000, 700, 100, 800, 200, 900, 300, 600, 400, 500].map(Duration::from_millis);
        assert_eq!(super::trimmed_exit_ping(samples), Duration::from_millis(550));
    }
}
