use crate::find_sidecar;
use anyhow::{bail, Result};
use ccproxy_core::{
    api::{Api, Me},
    control_plane_url, platform, probe, runtime,
    session::{Paths, Session},
    supervisor::Status,
    visitor,
};
use serde::Serialize;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use url::Url;

const LIMIT: Duration = Duration::from_secs(6);
const AI_HOSTS: &[(&str, bool)] = &[
    ("claude.ai", true),
    ("chatgpt.com", true),
    ("gemini.google.com", false),
    ("grok.com", false),
];

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Pass,
    Warn,
    Fail,
    Skipped,
}

#[derive(Serialize)]
struct Check {
    name: &'static str,
    outcome: Outcome,
    detail: String,
}

impl Check {
    fn new(name: &'static str, outcome: Outcome, detail: impl Into<String>) -> Self {
        Self {
            name,
            outcome,
            detail: detail.into(),
        }
    }
}

#[derive(Serialize)]
struct Report {
    platform: &'static str,
    architecture: &'static str,
    checks: Vec<Check>,
}

fn direct_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .redirects(0)
        .timeout(LIMIT)
        .build()
}

fn bounded<T: Send + 'static>(probe: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = send.send(probe());
    });
    receive.recv_timeout(LIMIT).ok()
}

fn stage(error: &ureq::Transport) -> &'static str {
    if error.kind() == ureq::ErrorKind::Dns {
        "DNS resolution"
    } else if error.to_string().to_ascii_lowercase().contains("tls") {
        "TLS handshake"
    } else if error.kind() == ureq::ErrorKind::ConnectionFailed {
        "TCP connection"
    } else {
        "HTTPS request"
    }
}

fn health(server: &str) -> Vec<Check> {
    let url = format!("{}/healthz", server.trim_end_matches('/'));
    let start = Instant::now();
    let result = bounded(move || direct_agent().get(&url).call());
    let (response, outcome) = match result {
        Some(Ok(response)) if (200..300).contains(&response.status()) => (response, Outcome::Pass),
        Some(Ok(response) | Err(ureq::Error::Status(_, response))) => (response, Outcome::Warn),
        Some(Err(ureq::Error::Transport(error))) => {
            return vec![Check::new(
                "control_plane",
                Outcome::Fail,
                format!("{} failed.", stage(&error)),
            )];
        }
        None => return vec![Check::new("control_plane", Outcome::Fail, "Timed out.")],
    };
    let mut report = vec![Check::new(
        "control_plane",
        outcome,
        format!(
            "HTTP {} in {} ms.",
            response.status(),
            start.elapsed().as_millis()
        ),
    )];
    if let Some(route) = control_route(response.remote_addr().ip()) {
        report.push(route);
    }
    report
}

#[cfg(target_os = "linux")]
fn control_route(peer: IpAddr) -> Option<Check> {
    let route = std::process::Command::new("ip")
        .args(["route", "get", &peer.to_string()])
        .output()
        .ok()?;
    if !route.status.success() {
        return Some(Check::new(
            "control_plane_route",
            Outcome::Warn,
            "Route lookup failed.",
        ));
    }
    let output = String::from_utf8_lossy(&route.stdout);
    let interface = output
        .split_whitespace()
        .skip_while(|word| *word != "dev")
        .nth(1)?;
    Some(if interface == "tun-aifree" {
        Check::new(
            "control_plane_route",
            Outcome::Warn,
            "The kernel route enters the aifree TUN.",
        )
    } else {
        Check::new(
            "control_plane_route",
            Outcome::Pass,
            "System route is outside the aifree TUN.",
        )
    })
}

#[cfg(not(target_os = "linux"))]
fn control_route(_peer: IpAddr) -> Option<Check> {
    None
}

fn mask(ip: Ipv4Addr) -> String {
    let [a, b, _, _] = ip.octets();
    format!("{a}.{b}.x.x")
}

struct HttpSample {
    status: u16,
    ms: u128,
    address: Option<Ipv4Addr>,
}

fn observed_http(host: &'static str, trace: bool) -> Option<HttpSample> {
    bounded(move || {
        let start = Instant::now();
        let agent = direct_agent();
        let url = format!(
            "https://{host}/{}",
            if trace { "cdn-cgi/trace" } else { "" }
        );
        let request = if trace {
            agent.get(&url)
        } else {
            agent.head(&url)
        };
        let response = match request.call() {
            Ok(response) | Err(ureq::Error::Status(_, response)) => response,
            Err(_) => return None,
        };
        let status = response.status();
        let address = if trace && status == 200 {
            let mut body = String::new();
            response
                .into_reader()
                .take(2049)
                .read_to_string(&mut body)
                .ok()?;
            (body.len() <= 2048)
                .then(|| probe::trace_ipv4(&body, host))
                .flatten()
        } else {
            None
        };
        Some(HttpSample {
            status,
            ms: start.elapsed().as_millis(),
            address,
        })
    })
    .flatten()
}

fn matches_rule(spec: &runtime::TunnelSpec, host: &str) -> bool {
    spec.exact_domains
        .iter()
        .any(|rule| host.eq_ignore_ascii_case(rule))
        || spec.domains.iter().any(|rule| {
            let rule = rule.trim_start_matches('.');
            host == rule
                || host
                    .strip_suffix(rule)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

fn live_route(paths: &Paths, session: &Session, status: &Status, me: Option<&Me>) -> Vec<Check> {
    let Some(fingerprint) = status.egress_fingerprint.as_deref() else {
        return vec![Check::new(
            "public_exit",
            Outcome::Skipped,
            "The active exit could not be identified.",
        )];
    };
    let config = match runtime::read_client_config(&paths.config()) {
        Ok(config) => config,
        Err(_) => {
            return vec![Check::new(
                "public_exit",
                Outcome::Warn,
                "The local configuration is unavailable.",
            )]
        }
    };
    let outbound = match runtime::render_exit_probe(&config, fingerprint) {
        Ok(outbound) => outbound,
        Err(_) => {
            return vec![Check::new(
                "public_exit",
                Outcome::Skipped,
                "The active route is changing.",
            )]
        }
    };
    let singbox = find_sidecar(None, "sing-box");
    let actual = probe::fetch_text(&singbox, &outbound, "egress", probe::TRACE_URL, LIMIT)
        .and_then(|body| probe::trace_ipv4(&body, "aifree.sg"));
    let expected = me.and_then(|me| probe::public_ipv4(me.egress_ip.as_deref()?));
    let mut checks = vec![match (expected, actual) {
        (Some(expected), Some(actual)) if expected == actual => Check::new(
            "public_exit",
            Outcome::Pass,
            format!("Observed {} agrees with the assigned exit.", mask(actual)),
        ),
        (Some(expected), Some(actual)) => Check::new(
            "public_exit",
            Outcome::Fail,
            format!(
                "Assigned {} and observed {} differ.",
                mask(expected),
                mask(actual)
            ),
        ),
        (_, Some(actual)) => Check::new(
            "public_exit",
            Outcome::Warn,
            format!("Observed {}. The assignment was unavailable.", mask(actual)),
        ),
        _ => Check::new(
            "public_exit",
            Outcome::Warn,
            "The exit IP probe returned no trusted public IPv4 address.",
        ),
    }];

    let spec = serde_json::from_slice(&config)
        .ok()
        .and_then(|value| runtime::extract(&value).ok());
    let baseline = spec
        .as_ref()
        .filter(|spec| !matches_rule(spec, "aifree.sg"))
        .and_then(|_| observed_http("aifree.sg", true))
        .and_then(|sample| sample.address);
    for &(host, trace) in AI_HOSTS {
        let Some(sample) = observed_http(host, trace) else {
            checks.push(Check::new(
                host,
                Outcome::Warn,
                "The system path did not return an HTTPS response.",
            ));
            continue;
        };
        let mut detail = format!("HTTP {} in {} ms.", sample.status, sample.ms);
        let mut outcome = if sample.status >= 400 {
            Outcome::Warn
        } else {
            Outcome::Pass
        };
        if let (Some(spec), Some(observed)) = (&spec, sample.address) {
            let rule_exit = matches_rule(spec, host);
            let expected = if rule_exit { actual } else { baseline };
            if let Some(expected) = expected {
                if expected == observed && actual.is_some() && actual == baseline {
                    detail.push_str(" The direct and assigned exits share an address, so the route is ambiguous.");
                    outcome = Outcome::Warn;
                } else if expected == observed {
                    detail.push_str(if rule_exit {
                        " The measured address agrees with the assigned route."
                    } else {
                        " The measured address agrees with the direct baseline."
                    });
                } else {
                    detail.push_str(" The measured address differs from the expected path.");
                    outcome = Outcome::Fail;
                }
            }
        }
        checks.push(Check::new(host, outcome, detail));
    }

    let udp =
        bounded(|| probe::stun::binding_ipv4("stun.cloudflare.com", 3478, Duration::from_secs(2)))
            .and_then(Result::ok);
    checks.push(match (udp, actual) {
        (Some(udp), Some(actual)) if udp == actual => Check::new(
            "udp_exit",
            Outcome::Pass,
            "STUN agrees with the measured HTTPS exit.",
        ),
        (Some(udp), Some(_)) => Check::new(
            "udp_exit",
            Outcome::Warn,
            format!("STUN returned a different address ({}).", mask(udp)),
        ),
        (Some(udp), None) => Check::new(
            "udp_exit",
            Outcome::Warn,
            format!(
                "STUN returned {}. The HTTPS exit was unavailable.",
                mask(udp)
            ),
        ),
        (None, _) => Check::new(
            "udp_exit",
            Outcome::Skipped,
            "No IPv4 STUN response was observed.",
        ),
    });

    let current = Status::for_paths(paths);
    if !Session::is_current(paths, &session.id)
        || current.as_ref().is_none_or(|current| {
            current.connection_id != status.connection_id
                || current.running_route() != status.running_route()
                || current.egress_fingerprint != status.egress_fingerprint
        })
        || !visitor_ready(paths, status)
        || paths.stop().exists()
    {
        return vec![Check::new(
            "public_exit",
            Outcome::Skipped,
            "The route changed during the checks. Run them again.",
        )];
    }
    checks
}

fn visitor_ready(paths: &Paths, status: &Status) -> bool {
    !visitor::required(paths)
        || visitor::guard_for_route(paths, status).is_some_and(|guard| {
            visitor::tunnel_view(paths, Some(guard)).is_some_and(|(state, _)| state == "running")
        })
}

pub fn run(paths: &Paths, server: Option<String>, json: bool) -> Result<()> {
    let session = Session::load(paths);
    let user_server = server.is_some();
    let server = server
        .or_else(|| session.as_ref().map(|session| session.server.clone()))
        .unwrap_or_else(control_plane_url);
    let url = Url::parse(&server)?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("Use a control-plane URL without credentials, a query, or a fragment.");
    }
    let mut checks = Vec::new();
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;
        let present =
            std::fs::metadata("/dev/net/tun").is_ok_and(|meta| meta.file_type().is_char_device());
        checks.push(if present {
            Check::new("tun_device", Outcome::Pass, "Available.")
        } else {
            Check::new("tun_device", Outcome::Warn, "The TUN device is missing.")
        });
    }
    let proxy = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ]
    .into_iter()
    .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()));
    checks.push(if proxy {
        Check::new(
            "proxy_environment",
            Outcome::Warn,
            "Proxy variables are set. These probes use the system path.",
        )
    } else {
        Check::new(
            "proxy_environment",
            Outcome::Pass,
            "No proxy variables are set.",
        )
    });
    let host = url
        .host_str()
        .expect("validated host")
        .trim_matches(['[', ']'])
        .to_owned();
    let port = url.port_or_known_default().expect("validated port");
    let dns = bounded(move || {
        (host.as_str(), port)
            .to_socket_addrs()
            .map(|mut addresses| addresses.next().is_some())
    });
    checks.push(match dns {
        Some(Ok(true)) => Check::new(
            "dns",
            Outcome::Pass,
            "The system resolver returned an address for the control plane.",
        ),
        _ => Check::new(
            "dns",
            Outcome::Fail,
            "The system resolver returned no address for the control plane.",
        ),
    });
    checks.extend(health(&server));

    let local_session = session.filter(|session| {
        !user_server || session.server.trim_end_matches('/') == server.trim_end_matches('/')
    });
    if let Some(session) = local_session {
        let stored = session.clone();
        let me = bounded(move || Api::new(&stored.server).and_then(|api| api.me(&stored.token)));
        let assigned = match me {
            Some(Ok(Some(me))) => {
                checks.push(Check::new(
                    "session",
                    Outcome::Pass,
                    "The device session is accepted.",
                ));
                Some(me)
            }
            Some(Ok(None)) => {
                checks.push(Check::new(
                    "session",
                    Outcome::Warn,
                    "The device session is no longer accepted.",
                ));
                None
            }
            _ => {
                checks.push(Check::new(
                    "session",
                    Outcome::Warn,
                    "The saved session could not be verified.",
                ));
                None
            }
        };
        let status = Status::for_paths(paths);
        match status {
            Some(status)
                if status.running_route().is_some()
                    && visitor_ready(paths, &status)
                    && !paths.stop().exists() =>
            {
                checks.push(Check::new(
                    "tunnel",
                    Outcome::Pass,
                    "The tunnel and its required visitor are running.",
                ));
                checks.extend(live_route(paths, &session, &status, assigned.as_ref()));
            }
            Some(status) if status.is_active() => {
                checks.push(Check::new(
                    "tunnel",
                    Outcome::Warn,
                    "The tunnel or visitor is still starting.",
                ));
            }
            _ => checks.push(Check::new(
                "tunnel",
                Outcome::Skipped,
                "There is no active tunnel for this session.",
            )),
        }
    } else {
        checks.push(Check::new(
            "session",
            Outcome::Skipped,
            "No saved device session for this control plane.",
        ));
    }

    let report = Report {
        platform: platform(),
        architecture: std::env::consts::ARCH,
        checks,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "aifree doctor — {} {}",
            report.platform, report.architecture
        );
        for check in report.checks {
            let result = match check.outcome {
                Outcome::Pass => "PASS",
                Outcome::Warn => "WARN",
                Outcome::Fail => "FAIL",
                Outcome::Skipped => "SKIP",
            };
            println!("{result:<4} {:<23} {}", check.name, check.detail);
        }
    }
    Ok(())
}
