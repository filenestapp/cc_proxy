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

#[derive(Deserialize, Serialize)]
pub(super) struct Location {
    country_code: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    isp: Option<String>,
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
    addresses: impl Iterator<Item = IpAddr>,
) -> BTreeMap<IpAddr, Location> {
    let mut unique = BTreeSet::new();
    let addresses: Vec<_> = addresses
        .filter_map(public)
        .filter(|ip| unique.insert(*ip))
        .collect();
    if addresses.is_empty() {
        return BTreeMap::new();
    }
    let ips: Vec<_> = addresses.iter().map(IpAddr::to_string).collect();
    let url = format!("{PROVIDER}/api/geoip-batch?ips={}", ips.join(","));
    let started = Instant::now();
    let mut geo: BTreeMap<IpAddr, Location> =
        read_json(agent, &url, Duration::from_secs(3)).unwrap_or_default();
    geo.retain(|ip, _| unique.contains(ip));
    // The first addresses are the three main exit cards, in display priority order.
    for ip in addresses.into_iter().take(3) {
        if geo.contains_key(&ip) {
            continue;
        }
        let remaining = LOOKUP_TIMEOUT.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        if let Some(location) = read_json(agent, &format!("{PROVIDER}/api/geoip/{ip}"), remaining) {
            geo.insert(ip, location);
        }
    }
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
