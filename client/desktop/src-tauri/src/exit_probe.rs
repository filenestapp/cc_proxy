use crate::{geography, latency::EXIT_SETUP_BUDGET, sidecar, visitor_route, App};
use ccproxy_core::probe::{fetch_text_result, FetchFailure};
use ccproxy_core::{runtime, session::{Paths, Session}, supervisor::Status, sync::{pinned_relay_id, route_preference}, visitor};
pub(super) use ccproxy_core::probe::{fetch_text, public_ipv4};
use serde::Serialize;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const IP_CHECK_URLS: [&str; 2] = ["https://v4.ident.me/", "https://api.ipify.org"];

#[derive(Serialize)]
#[serde(tag = "state", content = "ip", rename_all = "snake_case")]
pub(super) enum PublicExit {
    NotConnected,
    Checking,
    Unavailable,
    Verified(Ipv4Addr),
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Target {
    session_id: String,
    connection_id: Option<String>,
    route: (u32, u64),
    visitor_guard: Option<u32>,
    fingerprint: String,
    relay: Option<(u64, u64)>,
    transport: &'static str,
}

impl Target {
    pub(super) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(super) fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub(super) fn relay_key(&self) -> Option<(u64, u64)> {
        self.relay
    }

    fn new(paths: &Paths, session: &Session, status: &Status) -> Option<Self> {
        let route = status.running_route()?;
        let info = visitor::read_info(paths);
        let active = visitor_route(info.as_ref());
        if active != route_preference(paths, session)
            || pinned_relay_id(paths, session).is_some_and(|id| info.as_ref().is_none_or(|route| route.route_id != id))
        {
            return None;
        }
        let relay = info.filter(|_| active.uses_relay());
        let visitor_guard = if active.uses_relay() || visitor::required(paths) {
            let guard = visitor::guard_for_route(paths, status)?;
            let (state, _) = visitor::tunnel_view(paths, Some(guard))?;
            if state != "running" {
                return None;
            }
            Some(guard)
        } else {
            None
        };
        let transport = if active.uses_relay() {
            "relay"
        } else if visitor_guard.is_some() {
            "xtcp"
        } else {
            "public_entry"
        };
        Some(Self {
            session_id: session.id.clone(),
            connection_id: status.connection_id.clone(),
            route,
            visitor_guard,
            fingerprint: status.egress_fingerprint.clone()?,
            relay: relay.map(|info| (info.route_id, info.route_revision)),
            transport,
        })
    }

    pub(super) fn active(app: &App) -> Option<Self> {
        if app.paths.stop().exists() {
            return None;
        }
        let session = Session::load(&app.paths)?;
        Self::new(&app.paths, &session, &app.current_status()?)
    }

    pub(super) fn public_exit(&self, app: &App) -> PublicExit {
        self.display(app).0
    }

    fn display(&self, app: &App) -> (PublicExit, Option<FailureReport>) {
        match app
            .exit_observation
            .lock()
            .unwrap()
            .as_ref()
            .filter(|reading| &reading.target == self)
        {
            Some(reading) => (
                reading.address.map_or(PublicExit::Unavailable, PublicExit::Verified),
                reading.failure.clone(),
            ),
            None => (PublicExit::Checking, None),
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct FailureReport {
    checked_at: u64,
    transport: &'static str,
    failures: Vec<FetchFailure>,
}

pub(super) struct Observation {
    target: Target,
    address: Option<Ipv4Addr>,
    country: Option<String>,
    checked_at: Instant,
    failure: Option<FailureReport>,
}

pub(super) fn display(app: &App, session: &Session, status: &Status) -> (PublicExit, Option<FailureReport>) {
    let Some(target) = Target::new(&app.paths, session, status) else {
        return (PublicExit::Unavailable, None);
    };
    target.display(app)
}

/// Probe independently of the heartbeat and config sync so a slow HTTPS request cannot interrupt the tunnel.
pub(super) fn monitor(app: Arc<App>) {
    let binary = sidecar("sing-box");
    let config_path = app.paths.config();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let Some(target) = Target::active(&app) else {
            *app.exit_observation.lock().unwrap() = None;
            continue;
        };
        let recent = app.exit_observation.lock().unwrap().as_ref().is_some_and(|reading| {
            let retry_after = if reading.address.is_some() { 60 } else { 15 };
            reading.target == target && reading.checked_at.elapsed() < Duration::from_secs(retry_after)
        });
        if !recent {
            let (address, country, failure) = match lookup(&binary, &config_path, &target.fingerprint) {
                Ok((ip, country)) => (Some(ip), country, None),
                Err(failures) => (None, None, Some(FailureReport {
                    checked_at: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                    transport: target.transport,
                    failures,
                })),
            };
            if Target::active(&app).as_ref() == Some(&target) {
                *app.exit_observation.lock().unwrap() = Some(Observation {
                    target,
                    address,
                    country,
                    checked_at: Instant::now(),
                    failure,
                });
            }
        }
    }
}

pub(super) fn country(app: &App, session: &Session, status: &Status) -> Option<String> {
    let target = Target::new(&app.paths, session, status)?;
    let reading = app.exit_observation.lock().unwrap();
    let observation = reading.as_ref()?;
    if observation.target != target || observation.checked_at.elapsed() >= Duration::from_secs(90) {
        return None;
    }
    let expected = app
        .expected_exit
        .lock()
        .unwrap()
        .as_ref()
        .filter(|(id, _)| id == &session.id)
        .map(|(_, ip)| *ip);
    if expected.is_some() && expected != observation.address {
        return None;
    }
    observation.country.clone()
}

fn lookup(binary: &Path, config_path: &Path, fingerprint: &str) -> Result<(Ipv4Addr, Option<String>), Vec<FetchFailure>> {
    let config = runtime::read_client_config(config_path).map_err(|_| vec![FetchFailure::Setup])?;
    let outbound = runtime::render_exit_probe(&config, fingerprint).map_err(|_| vec![FetchFailure::Setup])?;
    let mut failures = Vec::new();
    for url in std::iter::once(geography::TRACE_URL).chain(IP_CHECK_URLS) {
        let failure = match fetch_text_result(binary, &outbound, "egress", url, EXIT_SETUP_BUDGET) {
            Ok(body) => {
                let address = if url == geography::TRACE_URL {
                    geography::parse_trace(&body).and_then(|trace| match trace.address {
                        std::net::IpAddr::V4(ip) => Some((ip, trace.country)),
                        _ => None,
                    })
                } else {
                    public_ipv4(&body).map(|ip| (ip, None))
                };
                if let Some(address) = address {
                    return Ok(address);
                }
                FetchFailure::InvalidResponse
            }
            Err(failure) => failure,
        };
        if !failures.contains(&failure) {
            failures.push(failure);
        }
    }
    Err(failures)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ready_multihop_visitor_can_verify_its_exit() {
        use ccproxy_core::sync::{select_route, RoutePreference};
        use std::fs;

        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::new(Some(directory.path().to_owned())).unwrap();
        let session = Session::new("https://cp.example".into(), "test-user".into(), "test-desktop".into(), "test-token".into());
        session.save(&paths).unwrap();
        select_route(&paths, &session, RoutePreference::RelayChain, Some(5)).unwrap();

        let pid = std::process::id();
        let mut status = Status {
            state: "running".into(),
            pid: Some(pid),
            message: String::new(),
            updated: 0,
            connection_id: Some("test-route".into()),
            supervisor_pid: Some(pid),
            route_generation: 3,
            egress_fingerprint: Some("test-outbound".into()),
            guard_scope: None,
            guard_verified: false,
        };
        let write_visitor_files = || {
            for path in [paths.visitor_toml(), paths.visitor_ca(), paths.visitor_token()] {
                fs::write(path, "test fixture").unwrap();
            }
        };
        write_visitor_files();
        let mut visitor_info = serde_json::json!({
            "proxy_name": "test-proxy",
            "bind_port": 20000,
            "exit_state": "ready",
            "transport": "relay",
            "route_id": 5,
            "route_revision": 1,
            "hops": [{"name": "First relay"}, {"name": "Second relay"}],
        });
        fs::write(paths.visitor_info(), visitor_info.to_string()).unwrap();
        let visitor_status = serde_json::json!({
            "state": "listening",
            "message": "",
            "updated": 0,
            "guard": pid,
            "route_key": format!("test-route:{pid}:3"),
            "fingerprint": visitor::fingerprint(&paths).unwrap(),
        });
        fs::write(paths.visitor_status(), visitor_status.to_string()).unwrap();

        let target = Target::new(&paths, &session, &status).expect("a ready relay chain must produce a probe target");
        assert_eq!(target.relay, Some((5, 1)));
        assert_eq!(target.visitor_guard, Some(pid));

        select_route(&paths, &session, RoutePreference::Relay, Some(9)).unwrap();
        assert!(Target::new(&paths, &session, &status).is_none(), "a pending switch must not probe the previous route");
        write_visitor_files();
        visitor_info["hops"] = serde_json::json!([]);
        fs::write(paths.visitor_info(), visitor_info.to_string()).unwrap();
        assert!(Target::new(&paths, &session, &status).is_none(), "a visitor for a different relay ID cannot verify the selected route");

        visitor_info["route_id"] = serde_json::json!(9);
        fs::write(paths.visitor_info(), visitor_info.to_string()).unwrap();
        assert!(Target::new(&paths, &session, &status).is_some(), "a ready single hop still supports verification");

        status.route_generation += 1;
        assert!(Target::new(&paths, &session, &status).is_none(), "a stale visitor guard must not verify a newer tunnel");
    }

    #[test]
    fn only_accepts_public_ipv4_from_the_probe() {
        assert_eq!(public_ipv4("8.8.4.4\n"), Some(Ipv4Addr::new(8, 8, 4, 4)));
        for reply in [
            "192.168.1.217",
            "10.99.0.3",
            "100.64.1.2",
            "127.0.0.1",
            "169.254.1.2",
            "198.18.0.1",
            "203.0.113.9",
            "255.255.255.255",
            "::1",
            "8.8.4.4:443",
            "<html>",
        ] {
            assert_eq!(public_ipv4(reply), None, "{reply}");
        }
    }
}
