use crate::{exit_probe, sidecar, App};
use ccproxy_core::{probe::FetchFailure, session::Session};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TRACE_HOSTS: [&str; 2] = ["aifree.sg", "app.aifree.sg"];
const REFRESH: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(30);
const MAX_REGION_AGE: Duration = Duration::from_secs(420);

#[derive(Default, Serialize)]
pub(super) struct TopologyGeo {
    pub(super) local: Option<String>,
    pub(super) exit: Option<String>,
}

pub(super) struct Observation {
    session: String,
    network: Option<IpAddr>,
    next_probe: Instant,
    region: Option<Region>,
}

pub(super) struct Region {
    address: IpAddr,
    country: String,
    seen: Instant,
}

impl Region {
    // An IP-only response can confirm an earlier observation, but cannot renew its age.
    pub(super) fn update(
        previous: Option<Self>,
        address: Option<IpAddr>,
        country: Option<String>,
        now: Instant,
    ) -> Option<Self> {
        if let (Some(address), Some(country)) = (address, country) {
            return Some(Self { address, country, seen: now });
        }
        previous.filter(|old| {
            address.is_none_or(|ip| ip == old.address) && old.code(now).is_some()
        })
    }

    pub(super) fn code(&self, now: Instant) -> Option<&str> {
        (now.saturating_duration_since(self.seen) < MAX_REGION_AGE)
            .then_some(self.country.as_str())
    }
}

impl Observation {
    fn matches(&self, session: &str, network: Option<IpAddr>) -> bool {
        self.session == session && self.network == network
    }

    fn country_at(&self, session: &str, now: Instant) -> Option<&str> {
        if self.session != session {
            return None;
        }
        self.region.as_ref()?.code(now)
    }

    fn after_probe(
        previous: Option<Self>,
        session: String,
        network: Option<IpAddr>,
        now: Instant,
        trace: Option<Trace>,
    ) -> Self {
        let address = trace.as_ref().map(|value| value.address);
        let country = trace.and_then(|value| value.country);
        let delay = if country.is_some() { REFRESH } else { RETRY };
        let previous = previous
            .filter(|value| network.is_some() && value.matches(&session, network))
            .and_then(|value| value.region);
        Self {
            session,
            network,
            next_probe: now + delay,
            region: Region::update(previous, address, country, now),
        }
    }
}

pub(super) struct Trace {
    pub(super) address: IpAddr,
    pub(super) country: Option<String>,
}

fn parse_trace(body: &str, expected_host: &str) -> Option<Trace> {
    let mut address = None;
    let mut country = None;
    let mut host = None;
    for line in body.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let field = match key {
            "h" => &mut host,
            "ip" => &mut address,
            "loc" => &mut country,
            _ => continue,
        };
        if field.replace(value).is_some() {
            return None;
        }
    }
    if host != Some(expected_host) {
        return None;
    }
    let raw = address?;
    let address = raw.parse::<IpAddr>().ok()?;
    match address {
        IpAddr::V4(_) => {
            exit_probe::public_ipv4(raw)?;
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            if segments[0] & 0xe000 != 0x2000 || (segments[0] == 0x2001 && segments[1] == 0xdb8) {
                return None;
            }
        }
    }
    let country = country
        .filter(|value| {
            value.len() == 2 && value.bytes().all(|c| c.is_ascii_uppercase()) && !matches!(*value, "XX" | "ZZ")
        })
        .map(str::to_owned);
    Some(Trace { address, country })
}

// Both requests use the same outbound. Never attach another IP's region to the first reply.
pub(super) fn probe_trace(
    budget: Duration,
    ipv4_only: bool,
    mut fetch: impl FnMut(&str, Duration) -> Result<String, FetchFailure>,
) -> Result<Trace, Vec<FetchFailure>> {
    let mut failures = Vec::new();
    let mut partial: Option<Trace> = None;
    let start = Instant::now();
    for (index, host) in TRACE_HOSTS.into_iter().enumerate() {
        // Reserve part of the original time limit for a second host on a timeout.
        let timeout = if index == 0 { budget * 2 / 3 } else { budget.saturating_sub(start.elapsed()) };
        if timeout.is_zero() {
            break;
        }
        let response = fetch(&format!("https://{host}/cdn-cgi/trace"), timeout)
            .and_then(|body| {
                parse_trace(&body, host)
                    .filter(|trace| !ipv4_only || trace.address.is_ipv4())
                    .ok_or(FetchFailure::InvalidResponse)
            });
        match response {
            Ok(trace) => {
                if partial.as_ref().is_some_and(|first| first.address != trace.address) {
                    continue;
                }
                if trace.country.is_some() {
                    return Ok(trace);
                }
                partial = Some(trace);
            }
            Err(error) if !failures.contains(&error) => failures.push(error),
            Err(_) => {}
        }
    }
    partial.ok_or(failures)
}

// A UDP connect without a send asks the OS for its selected local interface.
// The result invalidates the cache on a network change and is never transmitted.
fn network_key() -> Option<IpAddr> {
    for destination in [
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 9)),
        SocketAddr::from(("2001:db8::1".parse::<Ipv6Addr>().ok()?, 9)),
    ] {
        let bind = if destination.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        if let Ok(sock) = UdpSocket::bind(bind) {
            if sock.connect(destination).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    return Some(local.ip());
                }
            }
        }
    }
    None
}

pub(super) fn display(app: &App, session: Option<&Session>) -> TopologyGeo {
    let cached = app.geography.lock().unwrap();
    let local = cached
        .as_ref()
        .and_then(|value| value.country_at(&session?.id, Instant::now()))
        .map(str::to_owned);
    TopologyGeo { local, exit: None }
}

pub(super) fn monitor(app: Arc<App>) {
    let binary = sidecar("sing-box");
    let direct = serde_json::json!({
        "log": {"disabled": true},
        "outbounds": [{"type":"direct", "tag":"direct"}],
        "dns": {"servers":[{"type":"local","tag":"local"}],"final":"local"},
        "route": {"final":"direct","auto_detect_interface":true,"default_domain_resolver":"local"}
    });
    loop {
        std::thread::sleep(Duration::from_secs(3));
        let Some(session) = Session::load(&app.paths) else {
            *app.geography.lock().unwrap() = None;
            continue;
        };
        let network = network_key();
        {
            let mut cache = app.geography.lock().unwrap();
            match cache.as_ref() {
                Some(value) if value.matches(&session.id, network) => {
                    if Instant::now() < value.next_probe {
                        continue;
                    }
                }
                _ => *cache = None,
            }
        }
        let trace = probe_trace(Duration::from_secs(6), false, |url, timeout| {
            ccproxy_core::probe::fetch_text_result(&binary, &direct, "direct", url, timeout)
        });
        if Session::is_current(&app.paths, &session.id) && network_key() == network {
            let mut cache = app.geography.lock().unwrap();
            *cache = Some(Observation::after_probe(
                cache.take(),
                session.id,
                network,
                Instant::now(),
                trace.ok(),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ties_the_ip_and_region_to_one_first_party_trace() {
        let valid = parse_trace("h=aifree.sg\nip=8.8.8.8\nloc=SG\n", "aifree.sg").unwrap();
        assert_eq!(valid.country.as_deref(), Some("SG"));
        assert_eq!(valid.address.to_string(), "8.8.8.8");
        for text in [
            "h=other.example\nip=1.1.1.1\nloc=SG",
            "h=aifree.sg\nip=127.0.0.1\nloc=SG",
            "h=aifree.sg\nip=fc00::a\nloc=SG",
            "h=aifree.sg\nip=1.1.1.1\nloc=CN\nloc=SG",
        ] {
            assert!(parse_trace(text, "aifree.sg").is_none());
        }
        for unknown in ["XX", "T1", "sg", "ZZ"] {
            assert!(parse_trace(&format!("h=aifree.sg\nip=8.8.8.8\nloc={unknown}"), "aifree.sg")
                .unwrap()
                .country
                .is_none());
        }
    }

    #[test]
    fn a_partial_trace_only_accepts_the_same_address_from_the_requested_host() {
        for (backup, expected) in [
            ("h=app.aifree.sg\nip=8.8.8.8\nloc=SG", Some("SG")),
            ("h=app.aifree.sg\nip=1.1.1.1\nloc=SG", None),
            ("h=aifree.sg\nip=8.8.8.8\nloc=SG", None),
        ] {
            let trace = probe_trace(Duration::from_secs(6), false, |url, _| {
                if url == "https://aifree.sg/cdn-cgi/trace" {
                    Ok("h=aifree.sg\nip=8.8.8.8\nloc=XX".into())
                } else {
                    Ok(backup.into())
                }
            }).unwrap();
            assert_eq!(trace.address.to_string(), "8.8.8.8");
            assert_eq!(trace.country.as_deref(), expected);
        }
    }

    #[test]
    fn a_local_public_ip_change_invalidates_the_region_on_the_same_interface() {
        let now = Instant::now();
        let network = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)));
        let first = parse_trace("h=aifree.sg\nip=8.8.8.8\nloc=SG", "aifree.sg");
        let initial = Observation::after_probe(None, "session".into(), network, now, first);
        let next = parse_trace("h=aifree.sg\nip=1.1.1.1", "aifree.sg");
        let changed = Observation::after_probe(Some(initial), "session".into(), network, now + REFRESH, next);
        assert_eq!(changed.country_at("session", now + REFRESH), None);
    }

    #[test]
    fn a_failed_refresh_preserves_the_last_region_on_the_same_network() {
        let now = Instant::now();
        let network = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)));
        let first = Observation::after_probe(None, "session".into(), network, now, parse_trace("h=aifree.sg\nip=8.8.8.8\nloc=CN", "aifree.sg"));
        assert_eq!(first.next_probe, now + REFRESH);
        let refreshed = Observation::after_probe(
            Some(first), "session".into(), network, now + REFRESH, None,
        );
        assert_eq!(refreshed.next_probe, now + REFRESH + RETRY);
        assert_eq!(refreshed.country_at("session", now + REFRESH), Some("CN"));
        assert_eq!(refreshed.country_at("session", now + MAX_REGION_AGE), None);
        assert_eq!(refreshed.country_at("new session", now + REFRESH), None);
    }

    #[test]
    fn a_network_change_requires_a_new_region_observation() {
        let now = Instant::now();
        let network = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)));
        let first = Observation::after_probe(None, "session".into(), network, now, parse_trace("h=aifree.sg\nip=8.8.8.8\nloc=CN", "aifree.sg"));
        let different = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let refresh = Observation::after_probe(
            Some(first), "session".into(), different, now + RETRY, None,
        );
        assert_eq!(refresh.country_at("session", now + RETRY), None);
    }
}
