use super::{exit_probe, sidecar, App};
use ccproxy_core::{runtime, session::Session, visitor};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEADLINE: Duration = Duration::from_secs(5);
const REFRESH: Duration = Duration::from_secs(30);
const FRESH: Duration = Duration::from_secs(60);
const QUESTION: &[u8] = b"\x03rtt\x06aifree\x07invalid\x00\x00\x01\x00\x01";

#[derive(Clone, PartialEq, Eq)]
struct Target {
    exit: exit_probe::Target,
    relay: Option<visitor::RelayTarget>,
}

impl Target {
    fn active(app: &App) -> Option<Self> {
        let exit = exit_probe::Target::active(app)?;
        let relay = visitor::relay_target(&app.paths);
        if visitor::read_info(&app.paths).is_some_and(|info| info.transport == "relay") && relay.is_none() {
            return None;
        }
        Some(Self { exit, relay })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Pending,
    Ok,
    Timeout,
    Unavailable,
    Stale,
}

#[derive(Clone, Serialize)]
struct Reading {
    state: State,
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
    fn empty(state: State) -> Self {
        Self {
            state,
            ms: None,
            at_ms: None,
        }
    }

    fn from_result(result: io::Result<Duration>) -> Self {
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
    ingress: Reading,
    backhaul: Reading,
}

impl Display {
    pub(super) fn verified(&self) -> bool {
        self.path_confirmed
    }
}

impl Default for Display {
    fn default() -> Self {
        Self {
            measuring: false,
            path_confirmed: false,
            total: Reading::empty(State::Pending),
            ingress: Reading::empty(State::Pending),
            backhaul: Reading::empty(State::Pending),
        }
    }
}

#[derive(Default)]
pub(super) struct Cache {
    target: Option<Target>,
    result: Display,
    finished: Option<Instant>,
    force: bool,
}

pub(super) fn display(app: &App) -> Option<Display> {
    let current = Target::active(app)?;
    let cache = app.latency.lock().unwrap();
    if cache.target.as_ref() != Some(&current) {
        return Some(Display::default());
    }
    let mut view = cache.result.clone();
    let now = now_ms();
    for reading in [&mut view.total, &mut view.ingress, &mut view.backhaul] {
        reading.expire(now);
    }
    Some(view)
}

#[tauri::command]
pub(super) fn test_route_latency(app: tauri::State<'_, Arc<App>>) {
    if Target::active(&app).is_some() {
        let mut cache = app.latency.lock().unwrap();
        if !cache.result.measuring {
            cache.force = true;
        }
    }
}

pub(super) fn monitor(app: Arc<App>) {
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let Some(target) = Target::active(&app) else {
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
        let mut result = std::thread::scope(|scope| {
            let ingress = target
                .relay
                .as_ref()
                .map(|line| scope.spawn(|| ingress_rtt(line, &app.paths.visitor_ca())));
            let backhaul = target
                .relay
                .as_ref()
                .map(|line| scope.spawn(|| reported_rtt(&app, line)));
            let total = Reading::from_result(exit_rtt(
                &app.paths.config(),
                target.exit.fingerprint(),
                &sidecar("sing-box"),
            ));
            Display {
                measuring: false,
                path_confirmed: total.state == State::Ok,
                total,
                ingress: ingress.map_or_else(
                    || Reading::empty(State::Unavailable),
                    |handle| Reading::from_result(handle.join().unwrap()),
                ),
                backhaul: backhaul.map_or_else(|| Reading::empty(State::Unavailable), |handle| handle.join().unwrap()),
            }
        });
        if Target::active(&app).as_ref() == Some(&target) {
            let mut cache = app.latency.lock().unwrap();
            // Loss of a measurement alone does not invalidate a proven, unchanged transport.
            result.path_confirmed |= cache.result.path_confirmed;
            cache.result = result;
            cache.finished = Some(Instant::now());
        }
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

// Time the authenticated TLS exchange on a connected socket. A TCP proxy
// acknowledging the initial SYN cannot satisfy the certificate check.
fn ingress_rtt(line: &visitor::RelayTarget, ca: &Path) -> io::Result<Duration> {
    let end = Instant::now() + DEADLINE;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&fs::read(ca)?) {
        roots.add(cert.map_err(|_| invalid())?).map_err(|_| invalid())?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerName::try_from(line.tls_server_name.clone()).map_err(|_| invalid())?;
    let mut error = io::ErrorKind::NotConnected.into();
    static RESOLVING: AtomicBool = AtomicBool::new(false);
    for addr in resolve(&format!("{}:{}", line.server_addr, line.server_port), end, &RESOLVING)? {
        let mut socket = match TcpStream::connect_timeout(&addr, remaining(end)?) {
            Ok(s) => s,
            Err(e) => {
                error = e;
                continue;
            }
        };
        socket.set_write_timeout(Some(remaining(end)?))?;
        // frps accepts its explicit TLS discriminator before a normal TLS handshake.
        let mut tls = rustls::ClientConnection::new(config.into(), server).map_err(|_| invalid())?;
        let mut hello = vec![0x17];
        tls.write_tls(&mut hello)?;
        let start = Instant::now();
        socket.write_all(&hello)?;
        while tls.is_handshaking() {
            socket.set_read_timeout(Some(remaining(end)?))?;
            socket.set_write_timeout(Some(remaining(end)?))?;
            tls.complete_io(&mut socket)?;
        }
        return Ok(start.elapsed());
    }
    Err(error)
}

#[derive(Deserialize)]
struct Report {
    line_id: u64,
    revision: u64,
    state: State,
    rtt_ms: Option<f64>,
    age_ms: u64,
}

fn reported_rtt(app: &App, line: &visitor::RelayTarget) -> Reading {
    let Some(session) = Session::load(&app.paths) else {
        return Reading::empty(State::Unavailable);
    };
    static RESOLVING: AtomicBool = AtomicBool::new(false);
    let end = Instant::now() + DEADLINE;
    let http = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(DEADLINE)
        .resolver(move |host: &str| resolve(host, end, &RESOLVING))
        .build();
    let url = format!("{}/v1/relay-latency", session.server.trim_end_matches('/'));
    let response = match http
        .get(&url)
        .set("Authorization", &format!("Bearer {}", session.token))
        .call()
    {
        Ok(r) if r.status() == 200 => r,
        _ => return Reading::empty(State::Unavailable),
    };
    let Ok(r) = serde_json::from_reader::<_, Report>(response.into_reader().take(4096)) else {
        return Reading::empty(State::Unavailable);
    };
    if r.line_id != line.route_id || r.revision != line.revision {
        return Reading::empty(State::Unavailable);
    }
    let valid = r.rtt_ms.is_some_and(|ms| ms.is_finite() && ms > 0.0 && ms <= 5000.);
    let state = if r.age_ms >= 60000 {
        State::Stale
    } else if r.state == State::Ok && !valid {
        State::Unavailable
    } else {
        r.state
    };
    Reading {
        state,
        ms: r.rtt_ms.filter(|_| state == State::Ok),
        at_ms: Some(now_ms().saturating_sub(r.age_ms)),
    }
}

fn exchange(input: &mut impl Write, output: &mut impl Read) -> io::Result<Duration> {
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
    input.write_all(&query)?;
    input.flush()?;
    let mut size = [0; 2];
    output.read_exact(&mut size)?;
    let size = u16::from_be_bytes(size) as usize;
    if !(12 + QUESTION.len() + 14..=512).contains(&size) {
        return Err(invalid());
    }
    let mut response = vec![0; size];
    output.read_exact(&mut response)?;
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
fn exit_rtt(client_config: &Path, fingerprint: &str, binary: &Path) -> io::Result<Duration> {
    let bytes = runtime::read_client_config(client_config).map_err(|_| invalid())?;
    let config = runtime::render_exit_probe(&bytes, fingerprint).map_err(|_| invalid())?;
    let mut file = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(file.as_file_mut(), &config)?;
    file.flush()?;
    let mut command = Command::new(binary);
    command
        .arg("-c")
        .arg(file.path())
        .args(["tools", "connect", "--outbound", "egress", "192.0.2.254:53053"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command.spawn()?;
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let result = exchange(&mut input, &mut output).and_then(|_| exchange(&mut input, &mut output));
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(DEADLINE)
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut));
        let _ = child.kill();
        let _ = child.wait();
        result?
    })
}

#[cfg(test)]
mod tests;
