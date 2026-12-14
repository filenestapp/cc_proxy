//! Public probes and IP-level lookups used by the Claude network diagnostics.

use super::{elapsed, http, ExitReading, Failure};
use crate::exit_probe::public_ipv4;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::thread;
use std::time::{Duration, Instant};

const PROVIDER: &str = "https://ip.net.coffee";
const DOMESTIC_PROBES: &[&str] = &["2026.ip138.com", "my.ip.cn"];
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const HOST: &str = "claude.ai";
pub(super) const ANTHROPIC: &str = "www.anthropic.com";
pub(super) const CLOUDFLARE: &str = "1.1.1.1";

#[derive(Default, Serialize)]
pub(super) struct Report {
    pub(super) domestic: Option<ExitReading>,
    pub(super) geo: BTreeMap<IpAddr, Location>,
    pub(super) risk: Option<Risk>,
    pub(super) dns_resolvers: Option<Vec<IpAddr>>,
    pub(super) service: Option<ServiceStatus>,
    pub(super) route_changed: bool,
}

#[derive(Default, PartialEq, Serialize)]
pub(super) struct Location {
    country_code: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    isp: Option<String>,
}

impl Location {
    fn parse(value: &serde_json::Value, expected: IpAddr) -> Option<Self> {
        if let Some(ip) = value.get("ip") {
            if ip.as_str()?.parse::<IpAddr>().ok()?.to_canonical() != expected {
                return None;
            }
        }
        let field = |key: &str| {
            value
                .get(key)?
                .as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
        };
        let row = Self {
            country_code: field("country_code"),
            country: field("country"),
            region: field("region"),
            city: field("city"),
            isp: field("isp"),
        };
        (row != Self::default()).then_some(row)
    }

    fn complete(&self) -> bool {
        (self.country.is_some() || self.country_code.is_some())
            && self.city.is_some()
            && self.isp.is_some()
    }

    fn supplement(&mut self, other: Self) {
        let same_country = match (&self.country_code, &other.country_code) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => self.country.is_none() || other.country.is_none() || self.country == other.country,
        };
        if !same_country {
            return;
        }
        self.country_code = self.country_code.take().or(other.country_code);
        self.country = self.country.take().or(other.country);
        self.region = self.region.take().or(other.region);
        self.city = self.city.take().or(other.city);
        self.isp = self.isp.take().or(other.isp);
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Risk {
    ip: IpAddr,
    trust_score: Option<u8>,
    asn: Option<u32>,
    #[serde(rename = "asOrganization")]
    organization: Option<String>,
    country: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
    city: Option<String>,
    company_type: Option<String>,
    company_name: Option<String>,
    #[serde(rename = "isResidential")]
    residential: Option<bool>,
    is_datacenter: Option<bool>,
    is_mobile: Option<bool>,
    is_vpn: Option<bool>,
    is_proxy: Option<bool>,
    is_tor: Option<bool>,
    is_crawler: Option<bool>,
    is_abuser: Option<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ServiceStatus {
    None,
    Minor,
    Major,
    Critical,
    Maintenance,
}

fn public(address: IpAddr) -> Option<IpAddr> {
    let address = address.to_canonical();
    match address {
        IpAddr::V4(ip) => public_ipv4(&ip.to_string()).map(IpAddr::V4),
        IpAddr::V6(ip) => {
            let [prefix, second, ..] = ip.segments();
            (prefix & 0xe000 == 0x2000 && (prefix, second) != (0x2001, 0xdb8)).then_some(address)
        }
    }
}

fn read_json<T: DeserializeOwned>(agent: &ureq::Agent, url: &str, timeout: Duration) -> Option<T> {
    let response = agent.get(url).timeout(timeout).call().ok()?;
    if response.status() != 200 {
        return None;
    }
    serde_json::from_slice(&http::read_body(response, 32 * 1024).ok()?).ok()
}

fn domestic_address(body: &[u8]) -> Option<Ipv4Addr> {
    let body = std::str::from_utf8(body).ok()?;
    for line in body.lines() {
        let line = line.trim();
        // IP.cn returns a labeled value; IP138 includes the address in brackets.
        if let Some(text) = line
            .strip_prefix("ip\u{ff1a}")
            .or_else(|| line.strip_prefix("ip:"))
        {
            if let Some(ip) = text.split_whitespace().next().and_then(public_ipv4) {
                return Some(ip);
            }
        }
        for text in line.split('[').skip(1) {
            if let Some((value, _)) = text.split_once(']') {
                if let Some(ip) = public_ipv4(value) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

pub(super) fn domestic(agent: &ureq::Agent) -> ExitReading {
    let mut result = ExitReading::default();
    for &host in DOMESTIC_PROBES {
        let start = Instant::now();
        result = ExitReading {
            host: host.to_owned(),
            group: "domestic",
            via: "direct",
            family: Some(4),
            ..ExitReading::default()
        };
        let reply = agent
            .get(&format!("https://{host}/"))
            .timeout(LOOKUP_TIMEOUT)
            .call();
        match reply {
            Ok(response) => {
                result.status = Some(response.status());
                if response.status() == 200 {
                    match http::read_body(response, 24 * 1024) {
                        Ok(body) => {
                            result.ip = domestic_address(&body).map(IpAddr::V4);
                            if result.ip.is_none() {
                                result.error = Some(Failure::NoResponse);
                            }
                        }
                        Err(error) => result.error = Some(error),
                    }
                } else {
                    result.error = Some(Failure::Http);
                }
                result.ms = Some(elapsed(start));
            }
            Err(error) => {
                if let ureq::Error::Status(status, _) = &error {
                    result.status = Some(*status);
                    result.ms = Some(elapsed(start));
                }
                result.error = Some(http::transport_error(error));
            }
        }
        if result.ip.is_some() {
            break;
        }
    }
    result
}

pub(super) fn locations(
    agent: &ureq::Agent,
    exits: [Option<IpAddr>; 3],
    others: Vec<IpAddr>,
) -> BTreeMap<IpAddr, Location> {
    lookup_locations(exits, others, |url, timeout| read_json(agent, url, timeout))
}

fn lookup_locations(
    exits: [Option<IpAddr>; 3],
    others: Vec<IpAddr>,
    fetch: impl Fn(&str, Duration) -> Option<serde_json::Value> + Sync,
) -> BTreeMap<IpAddr, Location> {
    let exits: BTreeSet<_> = exits.into_iter().flatten().filter_map(public).collect();
    let addresses: BTreeSet<_> = exits
        .iter()
        .copied()
        .chain(others.into_iter().filter_map(public))
        .collect();
    if addresses.is_empty() {
        return BTreeMap::new();
    }
    let ips: Vec<_> = addresses.iter().map(IpAddr::to_string).collect();
    let url = format!("{PROVIDER}/api/geoip-batch?ips={}", ips.join(","));
    let started = Instant::now();
    let mut geo = BTreeMap::new();
    let batch = fetch(&url, Duration::from_secs(3));
    if let Some(rows) = batch.as_ref().and_then(serde_json::Value::as_object) {
        // Decode each address separately so one malformed entry cannot invalidate its neighbors.
        for (key, value) in rows {
            let Some(ip) = key
                .parse()
                .ok()
                .and_then(public)
                .filter(|ip| addresses.contains(ip))
            else {
                continue;
            };
            if let Some(row) = Location::parse(value, ip) {
                geo.insert(ip, row);
            }
        }
    }

    // Give each of the three visible exits the remaining budget, even if one request stalls.
    thread::scope(|scope| {
        let mut requests = Vec::new();
        let fetch = &fetch;
        for ip in exits {
            if geo.get(&ip).is_some_and(Location::complete) {
                continue;
            }
            requests.push((
                ip,
                scope.spawn(move || {
                    let remaining = LOOKUP_TIMEOUT.saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        return None;
                    }
                    let value = fetch(&format!("{PROVIDER}/api/geoip/{ip}"), remaining)?;
                    Location::parse(&value, ip)
                }),
            ));
        }
        for (ip, request) in requests {
            if let Ok(Some(row)) = request.join() {
                geo.entry(ip).or_default().supplement(row);
            }
        }
    });
    geo
}

pub(super) fn risk(agent: &ureq::Agent, ip: IpAddr) -> Option<Risk> {
    let ip = public(ip)?;
    let mut risk: Risk = read_json(
        agent,
        &format!("{PROVIDER}/api/iprisk/{ip}"),
        Duration::from_secs(6),
    )?;
    if risk.ip.to_canonical() != ip {
        return None;
    }
    risk.trust_score = risk.trust_score.filter(|score| *score <= 100);
    Some(risk)
}

pub(super) fn dns_resolvers(agent: &ureq::Agent) -> Option<Vec<IpAddr>> {
    #[derive(Deserialize)]
    struct ResolverResponse {
        token: String,
        dns_servers: Vec<IpAddr>,
    }

    let mut nonce = [0u8; 10];
    getrandom::fill(&mut nonce).ok()?;
    let token: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    for index in 1..=2 {
        let _ = agent
            .get(&format!(
                "https://{token}-{index}.d.ip.net.coffee/pixel.gif"
            ))
            .timeout(Duration::from_secs(2))
            .call();
    }
    let mut last = None;
    for _ in 0..2 {
        thread::sleep(Duration::from_millis(1500));
        let response: Option<ResolverResponse> = read_json(
            agent,
            &format!("{PROVIDER}/api/dns/result/{token}"),
            Duration::from_secs(3),
        );
        if let Some(response) = response.filter(|result| result.token == token) {
            let mut addresses: Vec<_> = response
                .dns_servers
                .into_iter()
                .filter_map(public)
                .collect();
            addresses.sort_unstable();
            addresses.dedup();
            addresses.truncate(6);
            if !addresses.is_empty() {
                return Some(addresses);
            }
            last = Some(addresses);
        }
    }
    last
}

pub(super) fn service_status(agent: &ureq::Agent) -> Option<ServiceStatus> {
    #[derive(Deserialize)]
    struct MirrorStatus {
        overall_indicator: ServiceStatus,
        fetched_at: String,
    }
    #[derive(Deserialize)]
    struct Status {
        indicator: ServiceStatus,
    }
    #[derive(Deserialize)]
    struct Response {
        status: Status,
    }
    let mirrored: Option<MirrorStatus> = read_json(
        agent,
        &format!("{PROVIDER}/claude/status.json"),
        Duration::from_secs(3),
    );
    if let Some(snapshot) = mirrored {
        if let Ok(fetched_at) = chrono::DateTime::parse_from_rfc3339(&snapshot.fetched_at) {
            let age = chrono::Utc::now()
                .signed_duration_since(fetched_at)
                .num_seconds();
            if (-300..=1800).contains(&age) {
                return Some(snapshot.overall_indicator);
            }
        }
    }
    let response: Response = read_json(
        agent,
        "https://status.claude.com/api/v2/status.json",
        Duration::from_secs(3),
    )?;
    Some(response.status.indicator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    #[test]
    fn only_incomplete_exit_rows_are_retried_and_valid_fields_are_preserved() {
        let first = IpAddr::from([1, 1, 1, 1]);
        let second = IpAddr::from([8, 8, 8, 8]);
        let requests = Mutex::new(Vec::new());
        let geo = lookup_locations(
            [Some(first), Some(second), Some(first)],
            vec![[9, 9, 9, 9].into(), [192, 168, 0, 1].into()],
            |url, timeout| {
                requests.lock().unwrap().push(url.to_owned());
                assert!(timeout <= LOOKUP_TIMEOUT);
                if url.contains("geoip-batch") {
                    return Some(json!({
                        "1.1.1.1": {"country_code":"sg", "city":" ", "isp":"Original"},
                        "8.8.8.8": {"country":"Canada", "city":"Ottawa", "isp":"Other"},
                        "9.9.9.9": {"city":false},
                        "8.8.4.4": {"country":"Unexpected"}
                    }));
                }
                Some(json!({"country_code":"SG", "city":"Singapore", "isp":"Replacement"}))
            },
        );
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(!requests[0].contains("192.168.0.1"));
        assert!(requests[1].ends_with("/geoip/1.1.1.1"));
        assert_eq!(geo.len(), 2);
        assert_eq!(geo[&first].city.as_deref(), Some("Singapore"));
        assert_eq!(geo[&first].isp.as_deref(), Some("Original"));
        assert_eq!(geo[&second].city.as_deref(), Some("Ottawa"));
    }

    #[test]
    fn a_batch_failure_does_not_lose_other_cards_or_accept_a_different_address() {
        let first = IpAddr::from([1, 1, 1, 1]);
        let second = IpAddr::from([8, 8, 8, 8]);
        let third = IpAddr::from([9, 9, 9, 9]);
        let geo = lookup_locations(
            [Some(first), Some(second), Some(third)],
            vec![],
            |url, _| {
                if url.ends_with("/geoip/8.8.8.8") {
                    Some(json!({"ip":"1.1.1.1", "city":"Wrong"}))
                } else if url.ends_with("/geoip/9.9.9.9") {
                    Some(json!({"ip":"9.9.9.9", "city":"Tokyo"}))
                } else {
                    None
                }
            },
        );
        assert_eq!(geo.len(), 1);
        assert_eq!(geo[&third].city.as_deref(), Some("Tokyo"));
    }

    #[test]
    fn domestic_parsers_pick_the_labeled_address() {
        let expected = Some(Ipv4Addr::new(8, 8, 4, 4));
        assert_eq!(
            domestic_address("ip：8.8.4.4 归属地：示例".as_bytes()),
            expected
        );
        assert_eq!(domestic_address(b"Address: [8.8.4.4]"), expected);
        assert_eq!(domestic_address(b"<title>Proxy 1.1.1.1</title>"), None);
        assert_eq!(domestic_address(b"ip:127.0.0.1"), None);
    }
}
