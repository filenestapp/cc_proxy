use super::{exit_probe, sidecar, App};
use ccproxy_core::runtime;
#[cfg(test)]
use ccproxy_core::visitor;
#[cfg(test)]
use rustls::pki_types::{pem::PemObject, CertificateDer};
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::Value;
#[cfg(test)]
use std::fs;
use std::io::{self, BufRead, Read, Write};
#[cfg(test)]
use std::net::{SocketAddr, ToSocketAddrs};
#[cfg(any(test, windows))]
use std::net::TcpStream;
use std::path::Path;
#[cfg(not(windows))]
use std::process::{Command, Stdio};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEADLINE: Duration = Duration::from_secs(5);
// Starting the helper and warming the exit connection have their own budget.
pub(super) const EXIT_SETUP_BUDGET: Duration = Duration::from_secs(12);
const REFRESH: Duration = Duration::from_secs(30);
const FRESH: Duration = Duration::from_secs(60);
const QUESTION: &[u8] = b"\x03rtt\x06aifree\x07invalid\x00\x00\x01\x00\x01";
const HTTPS_HOST: &str = "aifree.sg";
const HTTPS_PATH: &str = "/robots.txt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum State {
    Pending,
    Ok,
    Timeout,
    Unavailable,
    Stale,
}

#[derive(Clone, Serialize)]
pub(super) struct Reading {
    pub(super) state: State,
    ms: Option<f64>,
    at_ms: Option<u64>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl Reading {
    pub(super) fn empty(state: State) -> Self {
        Self {
            state,
            ms: None,
            at_ms: None,
        }
    }

    pub(super) fn from_result(result: io::Result<Duration>) -> Self {
        let (state, ms) = match result {
            Ok(d) if d <= DEADLINE => (State::Ok, Some((d.as_secs_f64() * 1000.).max(0.001))),
            Ok(_) => (State::Timeout, None),
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => (State::Timeout, None),
            Err(_) => (State::Unavailable, None),
        };
        Self {
            state,
            ms,
            at_ms: Some(now_ms()),
        }
    }

    fn expire(&mut self, now: u64) {
        if self
            .at_ms
            .is_some_and(|at| now.saturating_sub(at) >= FRESH.as_millis() as u64)
        {
            self.state = State::Stale;
            self.ms = None;
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct Display {
    #[serde(skip)]
    path_confirmed: bool,
    measuring: bool,
    total: Reading,
    total_method: Option<TotalMethod>,
}

impl Display {
    pub(super) fn verified(&self) -> bool {
        self.path_confirmed
    }

    fn snapshot(&self, now: u64) -> Self {
        let mut view = self.clone();
        view.total.expire(now);
        if view.measuring && view.total.state != State::Ok {
            view.total = Reading::empty(State::Pending);
        }
        if view.total.state == State::Pending {
            view.total_method = None;
        }
        view
    }
}

impl Default for Display {
    fn default() -> Self {
        Self {
            measuring: false,
            path_confirmed: false,
            total: Reading::empty(State::Pending),
            total_method: None,
        }
    }
}

#[derive(Default)]
pub(super) struct Cache {
    target: Option<exit_probe::Target>,
    result: Display,
    finished: Option<Instant>,
    force: bool,
}

pub(super) fn display(app: &App) -> Option<Display> {
    let current = exit_probe::Target::active(app)?;
    let cache = app.latency.lock().unwrap();
    if cache.target.as_ref() != Some(&current) {
        return Some(Display::default());
    }
    Some(cache.result.snapshot(now_ms()))
}

#[tauri::command]
pub(super) fn test_route_latency(app: tauri::State<'_, Arc<App>>) {
    if exit_probe::Target::active(&app).is_some() {
        {
            let mut cache = app.latency.lock().unwrap();
            if !cache.result.measuring {
                cache.force = true;
            }
        }
        super::dashboard::request_services(&app);
    }
}

pub(super) fn monitor(app: Arc<App>) {
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let Some(target) = exit_probe::Target::active(&app) else {
            *app.latency.lock().unwrap() = Cache::default();
            continue;
        };
        {
            let mut cache = app.latency.lock().unwrap();
            if cache.target.as_ref() != Some(&target) {
                *cache = Cache {
                    target: Some(target.clone()),
                    ..Cache::default()
                };
            }
            if !cache.force && cache.finished.is_some_and(|time| time.elapsed() < REFRESH) {
                continue;
            }
            cache.force = false;
            cache.result.measuring = true;
        }
        let supported = comparison_method(&app, target.session_id()) == TotalMethod::Exit;
        let (total, total_method) = choose_total(
            supported,
            || exit_rtt(&app.paths.config(), target.fingerprint(), &sidecar("sing-box")),
            || https_rtt(&app.paths.config(), target.fingerprint(), &sidecar("sing-box")),
        );
        let mut result = Display {
            measuring: false,
            path_confirmed: matches!(total_method, TotalMethod::Exit) && total.state == State::Ok,
            total,
            total_method: Some(total_method),
        };
        if exit_probe::Target::active(&app).as_ref() == Some(&target) {
            let mut cache = app.latency.lock().unwrap();
            // Loss of a measurement alone does not invalidate a proven, unchanged transport.
            result.path_confirmed |= cache.result.path_confirmed;
            cache.result = result;
            cache.finished = Some(Instant::now());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TotalMethod {
    Exit,
    Https,
}

pub(super) struct Capability {
    pub(super) session: String,
    pub(super) supported: bool,
    pub(super) checked: Instant,
}

impl Capability {
    pub(super) fn needs_refresh(&self, session: &str) -> bool {
        self.session != session
            || self.checked.elapsed() >= Duration::from_secs(if self.supported { 3600 } else { 600 })
    }
}

pub(super) fn comparison_method(app: &App, session_id: &str) -> TotalMethod {
    if app.latency_device.lock().unwrap().as_ref()
        .is_some_and(|entry| entry.session == session_id && entry.supported)
    {
        TotalMethod::Exit
    } else {
        TotalMethod::Https
    }
}

fn choose_total<E, H>(supported: bool, exit: E, https: H) -> (Reading, TotalMethod)
where
    E: FnOnce() -> io::Result<Duration>,
    H: FnOnce() -> io::Result<Duration>,
{
    if supported {
        if let Ok(value) = exit() {
            return (Reading::from_result(Ok(value)), TotalMethod::Exit);
        }
    }
    (Reading::from_result(https()), TotalMethod::Https)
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
    Warm,
    Finished(io::Result<T>),
}

pub(super) fn active_config(client_config: &Path, fingerprint: &str) -> io::Result<Value> {
    let bytes = runtime::read_client_config(client_config).map_err(|_| invalid())?;
    runtime::render_exit_probe(&bytes, fingerprint).map_err(|_| invalid())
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
    let (mut child, connection) = windows::start(binary, config, destination, scratch.path(), setup_end)?;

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
            Ok(ProbeEvent::Warm) => match wait(DEADLINE) {
                Ok(ProbeEvent::Finished(result)) => result,
                Ok(ProbeEvent::Warm) => Err(invalid()),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        let _ = child.kill();
        let _ = child.wait();
        result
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
            let code = words.next().filter(|value| value.len() == 3)
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|code| (200..=599).contains(code)).ok_or_else(invalid)?;
            status = Some(code);
        } else if line == b"\r\n" {
            return status.ok_or_else(invalid);
        }
    }
    Err(invalid())
}

fn head_response(reader: &mut impl BufRead) -> io::Result<()> {
    if response_status(reader)? == 200 { Ok(()) } else { Err(invalid()) }
}

fn tls_stream(host: &'static str, transport: ProbeStream) -> io::Result<io::BufReader<rustls::StreamOwned<rustls::ClientConnection, ProbeStream>>> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server = ServerName::try_from(host).map_err(|_| invalid())?;
    let tls = rustls::ClientConnection::new(Arc::new(config), server).map_err(|_| invalid())?;
    Ok(io::BufReader::new(rustls::StreamOwned::new(tls, transport)))
}

fn https_path(config: Value, binary: &Path) -> io::Result<Duration> {
    via_config(config, binary, "aifree.sg:443", EXIT_SETUP_BUDGET, |transport, send| {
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
        send.send(ProbeEvent::Warm).map_err(|_| invalid())?;
        round_trip()
    })
}

fn https_rtt(client_config: &Path, fingerprint: &str, binary: &Path) -> io::Result<Duration> {
    https_path(active_config(client_config, fingerprint)?, binary)
}

pub(super) fn service_response(config: Value, binary: &Path, host: &'static str) -> io::Result<(Duration, u16)> {
    via_config(config, binary, &format!("{host}:443"), DEADLINE, |transport, _| {
        let mut stream = tls_stream(host, transport)?;
        let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: aifree/{}\r\nConnection: close\r\n\r\n", env!("CARGO_PKG_VERSION"));
        let start = Instant::now();
        stream.get_mut().write_all(request.as_bytes())?;
        stream.get_mut().flush()?;
        let status = response_status(&mut stream)?;
        Ok((start.elapsed(), status))
    })
}

pub(super) fn compare_path(config: Value, binary: &Path, method: TotalMethod) -> io::Result<Duration> {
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

// The system resolver may block past a socket deadline. Keep at most one
// outstanding lookup per destination role if the OS resolver stops responding.
#[cfg(test)]
fn resolve(host: &str, end: Instant, busy: &'static AtomicBool) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse() {
        return Ok(vec![address]);
    }
    if busy.swap(true, Ordering::AcqRel) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let host = host.to_owned();
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = host.to_socket_addrs().map(|addresses| addresses.take(16).collect());
        busy.store(false, Ordering::Release);
        let _ = send.send(result);
    });
    receive
        .recv_timeout(remaining(end)?)
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

// frps serves Yamux on a verified TLS connection. Its ping header carries a
// nonce in the length field and has no payload or stream.
#[cfg(test)]
fn relay_ping(stream: &mut (impl Read + Write)) -> io::Result<Duration> {
    let mut frame = [0u8; 12];
    frame[1] = 2; // Ping
    frame[3] = 1; // SYN
    getrandom::fill(&mut frame[8..]).map_err(|_| invalid())?;
    let start = Instant::now();
    stream.write_all(&frame)?;
    stream.flush()?;
    let mut response = [0; 12];
    stream.read_exact(&mut response)?;
    let elapsed = start.elapsed();
    frame[3] = 2; // ACK
    if response != frame {
        return Err(invalid());
    }
    Ok(elapsed)
}

// A TCP handshake may be completed by a local proxy. Time a response sent by
// the relay itself after TLS authentication and a warm-up ping.
#[cfg(test)]
fn ingress_rtt(line: &visitor::RelayTarget, ca: &Path) -> io::Result<Duration> {
    let end = Instant::now() + DEADLINE;
    let (ca_data, server_name, prefix) = if line.hops.is_empty() {
        (fs::read(ca)?, line.tls_server_name.as_str(), 0x17)
    } else {
        let probe = line.ingress_probe.as_ref().ok_or(io::ErrorKind::NotFound)?;
        // The first forwarder answers this probe itself. The visitor still
        // authenticates the final relay over the full forwarding path.
        (probe.ca_pem.as_bytes().to_vec(), probe.tls_server_name.as_str(), 0)
    };
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&ca_data) {
        roots.add(cert.map_err(|_| invalid())?).map_err(|_| invalid())?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerName::try_from(server_name.to_owned()).map_err(|_| invalid())?;
    let mut error = io::ErrorKind::NotConnected.into();
    static RESOLVING: AtomicBool = AtomicBool::new(false);
    for addr in resolve(&format!("{}:{}", line.server_addr, line.server_port), end, &RESOLVING)? {
        let budget = remaining(end)?;
        let mut socket = match TcpStream::connect_timeout(&addr, budget) {
            Ok(s) => s,
            Err(e) => {
                error = e;
                continue;
            }
        };
        socket.set_write_timeout(Some(remaining(end)?))?;
        let mut tls = rustls::ClientConnection::new(config.into(), server).map_err(|_| invalid())?;
        let mut hello = vec![prefix];
        tls.write_tls(&mut hello)?;
        socket.write_all(&hello)?;
        while tls.is_handshaking() {
            socket.set_read_timeout(Some(remaining(end)?))?;
            socket.set_write_timeout(Some(remaining(end)?))?;
            tls.complete_io(&mut socket)?;
        }
        let mut stream = rustls::StreamOwned::new(tls, socket);
        let mut sample = Duration::ZERO;
        for _ in 0..2 {
            stream.sock.set_read_timeout(Some(remaining(end)?))?;
            stream.sock.set_write_timeout(Some(remaining(end)?))?;
            sample = relay_ping(&mut stream)?;
        }
        remaining(end)?;
        return Ok(sample);
    }
    Err(error)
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

// The first exchange establishes the regular VLESS path. The second measures
// only a round trip on the warmed connection, excluding helper and tunnel setup.
fn exit_path(config: Value, binary: &Path) -> io::Result<Duration> {
    via_config(config, binary, "192.0.2.254:53053", EXIT_SETUP_BUDGET, |mut transport, send| {
        exchange(&mut transport)?;
        send.send(ProbeEvent::Warm).map_err(|_| invalid())?;
        exchange(&mut transport)
    })
}

fn exit_rtt(client_config: &Path, fingerprint: &str, binary: &Path) -> io::Result<Duration> {
    exit_path(active_config(client_config, fingerprint)?, binary)
}

#[cfg(test)]
mod tests;
