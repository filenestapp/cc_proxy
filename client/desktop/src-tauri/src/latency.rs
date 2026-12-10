use super::{exit_probe, sidecar, App};
use ccproxy_core::{probe::{exit_path, https_path, DEADLINE}, runtime, session::Session, visitor};
pub(super) use ccproxy_core::probe::{compare_path, TotalMethod, EXIT_SETUP_BUDGET};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io;
use std::io::{Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REFRESH: Duration = Duration::from_secs(30);
const FRESH: Duration = Duration::from_secs(60);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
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

    pub(super) fn rtt_ms(&self) -> Option<f64> {
        self.ms.filter(|_| self.state == State::Ok)
    }

    pub(super) fn add_ping(&self, ms: f64) -> Option<Self> {
        Some(Self { ms: Some(self.rtt_ms()? + ms), ..self.clone() })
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
    ingress: Option<Reading>,
    relay_links: Vec<Reading>,
    backhaul: Option<Reading>,
}

impl Display {
    pub(super) fn verified(&self) -> bool {
        self.path_confirmed
    }

    fn snapshot(&self, now: u64) -> Self {
        let mut view = self.clone();
        view.total.expire(now);
        for reading in view.ingress.iter_mut().chain(view.relay_links.iter_mut()).chain(view.backhaul.iter_mut()) {
            reading.expire(now);
        }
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
            ingress: None,
            relay_links: Vec::new(),
            backhaul: None,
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

pub(super) fn exit_reading(app: &App, target: &exit_probe::Target) -> (Option<Reading>, bool) {
    let cache = app.latency.lock().unwrap();
    if cache.target.as_ref() != Some(target) {
        return (None, true);
    }
    let reading = (cache.result.total_method == Some(TotalMethod::Exit)).then(|| {
        let mut reading = cache.result.total.clone();
        reading.expire(now_ms());
        reading
    });
    (reading, cache.result.measuring)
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
        let relay = visitor::relay_target(&app.paths)
            .filter(|line| target.relay_key() == Some((line.route_id, line.revision)));
        let session = Session::load(&app.paths).filter(|session| session.id == target.session_id());
        let mut result = std::thread::scope(|scope| {
            let ingress = relay.as_ref()
                .map(|line| scope.spawn(|| ingress_rtt(line, &app.paths.visitor_ca())));
            let backhaul = relay.as_ref().zip(session.as_ref())
                .map(|(line, session)| scope.spawn(|| reported_rtt(session, line)));
            let supported = comparison_method(&app, target.session_id()) == TotalMethod::Exit;
            let (total, total_method) = choose_total(
                supported,
                || exit_rtt(&app.paths.config(), target.fingerprint(), &sidecar("sing-box")),
                || https_rtt(&app.paths.config(), target.fingerprint(), &sidecar("sing-box")),
            );
            let (relay_links, backhaul) = match backhaul {
                Some(handle) => {
                    let (relay_links, backhaul) = handle.join().unwrap();
                    (relay_links, Some(backhaul))
                }
                None => (Vec::new(), None),
            };
            Display {
                measuring: false,
                path_confirmed: matches!(total_method, TotalMethod::Exit) && total.state == State::Ok,
                total,
                total_method: Some(total_method),
                ingress: ingress.map(|handle| Reading::from_result(handle.join().unwrap())),
                relay_links,
                backhaul,
            }
        });
        if exit_probe::Target::active(&app).as_ref() == Some(&target) {
            let mut cache = app.latency.lock().unwrap();
            // Loss of a measurement alone does not invalidate a proven, unchanged transport.
            result.path_confirmed |= cache.result.path_confirmed;
            cache.result = result;
            cache.finished = Some(Instant::now());
        }
    }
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

pub(super) fn active_config(client_config: &Path, fingerprint: &str) -> io::Result<Value> {
    let bytes = runtime::read_client_config(client_config).map_err(|_| invalid())?;
    runtime::render_exit_probe(&bytes, fingerprint).map_err(|_| invalid())
}

fn https_rtt(client_config: &Path, fingerprint: &str, binary: &Path) -> io::Result<Duration> {
    https_path(active_config(client_config, fingerprint)?, binary)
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

// frps serves Yamux on a verified TLS connection. Its ping header carries a
// nonce in the length field and has no payload or stream.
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

fn exit_rtt(client_config: &Path, fingerprint: &str, binary: &Path) -> io::Result<Duration> {
    exit_path(active_config(client_config, fingerprint)?, binary)
}

#[derive(Deserialize)]
struct Report {
    line_id: u64,
    revision: u64,
    #[serde(flatten)]
    backhaul: LinkReport,
    #[serde(default)]
    relay_links: Vec<LinkReport>,
    middle: Option<LinkReport>,
}

#[derive(Deserialize)]
struct LinkReport {
    state: State,
    rtt_ms: Option<f64>,
    age_ms: u64,
}

fn missing_relay_readings() -> (Vec<Reading>, Reading) {
    (Vec::new(), Reading::empty(State::Unavailable))
}

fn reported_rtt(session: &Session, line: &visitor::RelayTarget) -> (Vec<Reading>, Reading) {
    static RESOLVING: AtomicBool = AtomicBool::new(false);
    let end = Instant::now() + DEADLINE;
    let http = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(DEADLINE)
        .resolver(move |host: &str| resolve(host, end, &RESOLVING))
        .build();
    let url = format!("{}/v1/relay-latency", session.server.trim_end_matches('/'));
    let mut request = http.get(&url).set("Authorization", &format!("Bearer {}", session.token))
        .query("route_id", &line.route_id.to_string());
    if !line.hops.is_empty() {
        request = request.query("route", "chain");
    }
    let response = match request.call() {
        Ok(r) if r.status() == 200 => r,
        _ => return missing_relay_readings(),
    };
    let Ok(r) = serde_json::from_reader::<_, Report>(response.into_reader().take(1 << 20)) else {
        return missing_relay_readings();
    };
    if r.line_id != line.route_id || r.revision != line.revision {
        return missing_relay_readings();
    }
    let links = if r.relay_links.is_empty() {
        r.middle.into_iter().collect()
    } else {
        r.relay_links
    };
    (links.into_iter().map(LinkReport::reading).collect(), r.backhaul.reading())
}

impl LinkReport {
    fn reading(self) -> Reading {
        let valid = self.rtt_ms.is_some_and(|ms| ms.is_finite() && ms > 0.0 && ms <= 5000.);
        let state = if self.age_ms >= 60000 {
            State::Stale
        } else if self.state == State::Ok && !valid {
            State::Unavailable
        } else {
            self.state
        };
        Reading {
            state,
            ms: self.rtt_ms.filter(|_| state == State::Ok),
            at_ms: Some(now_ms().saturating_sub(self.age_ms)),
        }
    }
}

#[cfg(test)]
mod tests;
