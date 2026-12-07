use crate::{geography, latency::EXIT_SETUP_BUDGET, sidecar, visitor_route, App};
use ccproxy_core::{runtime, session::{Paths, Session}, supervisor::Status, sync::{pinned_relay_id, route_preference}, visitor};
use serde::Serialize;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
}

impl Target {
    pub(super) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(super) fn fingerprint(&self) -> &str {
        &self.fingerprint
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
        Some(Self {
            session_id: session.id.clone(),
            connection_id: status.connection_id.clone(),
            route,
            visitor_guard,
            fingerprint: status.egress_fingerprint.clone()?,
            relay: relay.map(|info| (info.route_id, info.route_revision)),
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
        match app
            .exit_observation
            .lock()
            .unwrap()
            .as_ref()
            .filter(|reading| &reading.target == self)
        {
            Some(reading) => reading.address.map_or(PublicExit::Unavailable, PublicExit::Verified),
            None => PublicExit::Checking,
        }
    }
}

pub(super) struct Observation {
    target: Target,
    address: Option<Ipv4Addr>,
    country: Option<String>,
    checked_at: Instant,
}

pub(super) fn display(app: &App, session: &Session, status: &Status) -> PublicExit {
    let Some(target) = Target::new(&app.paths, session, status) else {
        return PublicExit::Unavailable;
    };
    target.public_exit(app)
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
            let (address, country) = lookup(&binary, &config_path, &target.fingerprint).unzip();
            if Target::active(&app).as_ref() == Some(&target) {
                *app.exit_observation.lock().unwrap() = Some(Observation {
                    target,
                    address,
                    country: country.flatten(),
                    checked_at: Instant::now(),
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

fn lookup(binary: &Path, config_path: &Path, fingerprint: &str) -> Option<(Ipv4Addr, Option<String>)> {
    let config = runtime::read_client_config(config_path).ok()?;
    let outbound = runtime::render_exit_probe(&config, fingerprint).ok()?;
    if let Some(trace) =
        fetch_text(binary, &outbound, "egress", geography::TRACE_URL, EXIT_SETUP_BUDGET)
            .and_then(|body| geography::parse_trace(&body))
    {
        if let std::net::IpAddr::V4(ip) = trace.address {
            return Some((ip, trace.country));
        }
    }
    // The original IP-only services can still verify an IPv4 when region data is unavailable.
    IP_CHECK_URLS
        .iter()
        .find_map(|url| public_ipv4(&fetch_text(binary, &outbound, "egress", url, EXIT_SETUP_BUDGET)?).map(|ip| (ip, None)))
}

pub(super) fn fetch_text(binary: &Path, probe: &serde_json::Value, outbound: &str, url: &str, timeout: Duration) -> Option<String> {
    let mut command = Command::new(binary);
    command
        .args(["-c", "stdin", "tools", "fetch", "--outbound", outbound, url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command.spawn().ok()?;
    if serde_json::to_writer(child.stdin.take().expect("piped stdin"), probe).is_ok() {
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => {
                    let mut body = String::new();
                    child.stdout.take()?.take(2049).read_to_string(&mut body).ok()?;
                    return (body.len() <= 2048).then_some(body);
                }
                Ok(Some(_)) => return None,
                Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
                _ => break,
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

pub(super) fn public_ipv4(reply: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = reply.trim().parse().ok()?;
    let reserved = matches!(
        ip.octets(),
        [0 | 224..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, ..] | [198, 18..=19, ..]
    );
    (!reserved && !ip.is_private() && !ip.is_loopback() && !ip.is_link_local() && !ip.is_documentation()).then_some(ip)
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
