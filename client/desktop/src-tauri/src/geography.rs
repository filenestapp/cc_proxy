use crate::{exit_probe, sidecar, App};
use ccproxy_core::session::Session;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const TRACE_URL: &str = "https://aifree.sg/cdn-cgi/trace";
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
    country: Option<(String, Instant)>,
}

impl Observation {
    fn matches(&self, session: &str, network: Option<IpAddr>) -> bool {
        self.session == session && self.network == network
    }

    fn country_at(&self, session: &str, now: Instant) -> Option<&str> {
        let (country, seen) = self.country.as_ref()?;
        (self.session == session && now.saturating_duration_since(*seen) < MAX_REGION_AGE)
            .then_some(country.as_str())
    }

    fn after_probe(
        previous: Option<Self>,
        session: String,
        network: Option<IpAddr>,
        now: Instant,
        country: Option<String>,
    ) -> Self {
        let delay = if country.is_some() { REFRESH } else { RETRY };
        let country = country.map(|value| (value, now)).or_else(|| {
            previous
                .filter(|value| network.is_some() && value.matches(&session, network))
                .and_then(|value| value.country)
        });
        Self {
            session,
            network,
            next_probe: now + delay,
            country,
        }
    }
}

pub(super) struct Trace {
    pub(super) address: IpAddr,
    pub(super) country: Option<String>,
}

pub(super) fn parse_trace(body: &str) -> Option<Trace> {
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
    if host != Some("aifree.sg") {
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
        let country = exit_probe::fetch_text(&binary, &direct, "direct", TRACE_URL, Duration::from_secs(6))
            .and_then(|body| parse_trace(&body))
            .and_then(|trace| trace.country);
        if Session::is_current(&app.paths, &session.id) && network_key() == network {
            let mut cache = app.geography.lock().unwrap();
            *cache = Some(Observation::after_probe(
                cache.take(),
                session.id,
                network,
                Instant::now(),
                country,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ties_the_ip_and_region_to_one_first_party_trace() {
        let valid = parse_trace("h=aifree.sg\nip=8.8.8.8\nloc=SG\n").unwrap();
        assert_eq!(valid.country.as_deref(), Some("SG"));
        assert_eq!(valid.address.to_string(), "8.8.8.8");
        for text in [
            "h=other.example\nip=1.1.1.1\nloc=SG",
            "h=aifree.sg\nip=127.0.0.1\nloc=SG",
            "h=aifree.sg\nip=fc00::a\nloc=SG",
            "h=aifree.sg\nip=1.1.1.1\nloc=CN\nloc=SG",
        ] {
            assert!(parse_trace(text).is_none());
        }
        for unknown in ["XX", "T1", "sg", "ZZ"] {
            assert!(parse_trace(&format!("h=aifree.sg\nip=8.8.8.8\nloc={unknown}"))
                .unwrap()
                .country
                .is_none());
        }
    }

    #[test]
    fn a_failed_refresh_preserves_the_last_region_on_the_same_network() {
        let now = Instant::now();
        let network = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)));
        let first = Observation::after_probe(None, "session".into(), network, now, Some("CN".into()));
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
        let first = Observation::after_probe(None, "session".into(), network, now, Some("CN".into()));
        let different = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let refresh = Observation::after_probe(
            Some(first), "session".into(), different, now + RETRY, None,
        );
        assert_eq!(refresh.country_at("session", now + RETRY), None);
    }
}
