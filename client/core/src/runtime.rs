//! The privilege boundary of the tunnel supervisor (review finding CC-01).
//!
//! The supervisor runs as root / Administrator, but the sing-box config it is asked to run is written by the
//! unprivileged client into a user-writable directory. A config is code for a root process (`log.output` writes
//! anywhere, outbounds and paths can be pointed anywhere), and files in that directory can be swapped or
//! symlinked at any time. So the supervisor:
//!
//! 1. reads the user's config once per change, as a plain file of bounded size;
//! 2. extracts only the parameters a tunnel needs ([`TunnelSpec`]) and validates each one;
//! 3. renders the sing-box config itself from those parameters and requires the user's file to be exactly that
//!    rendering (any additional or different field is rejected);
//! 4. writes the rendering, with its own cache path, into a protected runtime directory owned by root /
//!    Administrators, where it also keeps its working files, log and status. `sing-box check`, the initial start,
//!    every reload and every restart use that one protected copy.
//!
//! The user directory is only ever read (the config) or stat'ed (heartbeat, stop file) by the privileged side.
//!
//! The rendering must match what the control plane's `egress/gen.py` produces for `mode=app`; the fixtures in
//! `tests/fixtures` (regenerate with `tests/fixtures/regen.py`) pin that contract.

use crate::fsguard::{self, Trust};
use crate::sysdns::valid_domain;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const FAKEIP_RANGE: &str = "198.18.0.0/15";
pub const TUN_ADDRESS: &str = "172.19.0.1/30";
pub(crate) const TUN_IPV6_ADDRESS: &str = "fdcc:50b5:6f77::1/126";
pub(crate) const STUN_RULE_INDEX: usize = 2;
pub(crate) const EXIT_DNS_ADDRESS: &str = "192.0.2.53";
const FLOW: &str = "xtls-rprx-vision";
const FINGERPRINTS: &[&str] = &["chrome", "firefox", "edge", "safari", "ios", "android", "random"];
const MAX_CONFIG_BYTES: u64 = 1 << 20;
const MAX_RULE_ITEMS: usize = 500;

#[derive(Debug, Clone, PartialEq)]
pub enum Resolver {
    Exit,
    Dhcp,
    Local,
    Udp(IpAddr),
}

impl Resolver {
    fn tag(&self) -> &'static str {
        if *self == Self::Exit { "exit-dns" } else { "direct-dns" }
    }

    fn for_host(&self) -> &Self {
        // The Windows local DNS transport reads the adapters' configured servers.
        // The DHCP transport needs a new DHCP offer, which may never arrive.
        if cfg!(windows) && *self == Self::Dhcp {
            &Self::Local
        } else {
            self
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunPolicy {
    Proxy,
    Reject,
}

/// Everything a client tunnel needs; nothing else crosses the privilege boundary.
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelSpec {
    pub server: String,
    pub server_port: u16,
    pub uuid: String,
    pub server_name: String,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub domains: Vec<String>,
    pub exact_domains: Vec<String>,
    pub process_names: Vec<String>,
    pub process_paths: Vec<String>,
    pub block_quic: bool,
    pub stun: Option<StunPolicy>,
    pub resolver: Resolver,
    #[cfg(target_os = "macos")]
    pub(crate) native_peers: crate::native_peers::Policy,
}

// ---- protected runtime directory ------------------------------------------------------------------------

/// The supervisor's own directory. Never derived from arguments or environment the client controls.
pub fn protected_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/CCProxy")
    } else if cfg!(windows) {
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("CCProxy")
    } else {
        PathBuf::from("/var/lib/ccproxy")
    }
}

pub fn status_path() -> PathBuf {
    protected_dir().join("status.json")
}

fn trust(require_privileged: bool) -> Trust {
    if require_privileged { Trust::Privileged } else { Trust::Unchecked }
}

/// Create (if needed) and verify the protected directory with [`fsguard::prepare_dir`]: only root (Unix) or
/// SYSTEM / Administrators (Windows) may write to it or to any directory above it, judged from owner, mode bits
/// and ACLs, including grants that existed before. A pre-existing directory that fails is moved aside and
/// recreated. `require_privileged` is false only in tests.
pub fn prepare_protected_dir(dir: &Path, require_privileged: bool) -> Result<()> {
    fsguard::prepare_dir(dir, trust(require_privileged))
}

/// Re-check the protected directory without changing it. The supervisor calls this before each write there.
pub fn verify_protected_dir(dir: &Path, require_privileged: bool) -> Result<()> {
    fsguard::verify_dir(dir, trust(require_privileged))
}

/// Write a file inside the protected directory: a freshly created temp file renamed over `path`, so an entry left
/// at `path` or at its temp name (link, hard link, foreign file) is replaced, never written through. `private`:
/// 0600, else 0644.
pub fn write_protected(path: &Path, data: &[u8], private: bool) -> Result<()> {
    fsguard::replace_file(path, data, if private { 0o600 } else { 0o644 })
}

/// Before reusing an existing file in the protected directory (sing-box's cache): remove it unless it is a plain,
/// single-link file that only root / Administrators own and can write. See [`fsguard::clean_file`].
pub fn clean_protected_file(path: &Path, require_privileged: bool) -> Result<()> {
    fsguard::clean_file(path, trust(require_privileged))
}

/// Open the supervisor's log in the protected directory for appending, after the same check.
pub fn open_protected_log(path: &Path, require_privileged: bool) -> Result<std::fs::File> {
    fsguard::open_log(path, trust(require_privileged))
}

// ---- reading the client's config ------------------------------------------------------------------------

/// Read the client's config: reached without passing through a link or reparse point (system links on Unix aside,
/// see [`fsguard::open_without_links`]), then checked on that same handle to be a regular file with a single link
/// and at most 1 MiB.
pub fn read_client_config(path: &Path) -> Result<Vec<u8>> {
    fsguard::read_regular_file(path, MAX_CONFIG_BYTES)
}

/// Accept a client config: extract and validate the spec, require the file to be exactly its rendering, and return
/// the rendering with the supervisor's own cache path.
pub fn accept(client_config: &[u8], cache_path: &Path) -> Result<(TunnelSpec, Value)> {
    let value: Value = serde_json::from_slice(client_config).context("config is not JSON")?;
    let spec = extract(&value)?;
    // The extension is validated by extract. Keep it out of sing-box and
    // still require every engine field to match the canonical rendering.
    #[cfg(target_os = "macos")]
    let value = {
        let mut config = value;
        config.as_object_mut().context("expected a config object")?.remove(crate::native_peers::KEY);
        config
    };
    if render(&spec, None) != value {
        bail!("config contains fields or values outside what the tunnel uses; refusing it");
    }
    let protected = render_for_host(&spec, Some(cache_path));
    Ok((spec, protected))
}

// ---- spec extraction and validation ----------------------------------------------------------------------

fn s<'a>(v: &'a Value, ptr: &str) -> Result<&'a str> {
    v.pointer(ptr).and_then(|x| x.as_str()).ok_or_else(|| anyhow!("config: {ptr} missing or not a string"))
}

fn string_list(v: Option<&Value>, what: &str) -> Result<Vec<String>> {
    let Some(v) = v else { return Ok(Vec::new()) };
    let arr = v.as_array().ok_or_else(|| anyhow!("config: {what} is not a list"))?;
    if arr.len() > MAX_RULE_ITEMS {
        bail!("config: too many {what}");
    }
    arr.iter()
        .map(|x| x.as_str().map(String::from).ok_or_else(|| anyhow!("config: {what} entries must be strings")))
        .collect()
}

fn valid_uuid(u: &str) -> bool {
    let parts: Vec<&str> = u.split('-').collect();
    parts.len() == 5
        && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_host(h: &str) -> bool {
    h.parse::<IpAddr>().is_ok() || valid_domain(&h.to_ascii_lowercase())
}

fn valid_process_value(p: &str) -> bool {
    !p.is_empty() && p.len() <= 1024 && !p.chars().any(|c| c.is_control())
}

/// Pull the tunnel parameters out of a client config. Structure beyond these is checked by [`accept`].
pub fn extract(v: &Value) -> Result<TunnelSpec> {
    let out = v.pointer("/outbounds/0").ok_or_else(|| anyhow!("config: no egress outbound"))?;
    let server = s(out, "/server")?.to_string();
    let port = out.pointer("/server_port").and_then(|p| p.as_u64()).ok_or_else(|| anyhow!("config: server_port"))?;
    let uuid = s(out, "/uuid")?.to_string();
    let server_name = s(out, "/tls/server_name")?.to_ascii_lowercase();
    let fingerprint = s(out, "/tls/utls/fingerprint")?.to_string();
    let public_key = s(out, "/tls/reality/public_key")?.to_string();
    let short_id = s(out, "/tls/reality/short_id")?.to_string();

    if !valid_host(&server) {
        bail!("config: server is not a host name or IP address");
    }
    if !(1..=65535).contains(&port) {
        bail!("config: server_port out of range");
    }
    if !valid_uuid(&uuid) {
        bail!("config: uuid is malformed");
    }
    if !valid_domain(&server_name) {
        bail!("config: server_name is not a domain name");
    }
    if !FINGERPRINTS.contains(&fingerprint.as_str()) {
        bail!("config: unknown TLS fingerprint");
    }
    if public_key.len() != 43 || !public_key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bail!("config: Reality public key is malformed");
    }
    if short_id.len() > 16 || short_id.len() % 2 != 0 || !short_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("config: Reality short_id is malformed");
    }

    // Rules: domains from the fake-IP DNS rule, processes and QUIC blocking from the route rules.
    let mut domains = Vec::new();
    let mut exact_domains = Vec::new();
    for rule in v.pointer("/dns/rules").and_then(|r| r.as_array()).into_iter().flatten() {
        if rule.get("server").and_then(|x| x.as_str()) == Some("fakeip") {
            domains.extend(string_list(rule.get("domain_suffix"), "domain_suffix")?);
            exact_domains.extend(string_list(rule.get("domain"), "domain")?);
        }
    }
    if domains.len() > MAX_RULE_ITEMS || exact_domains.len() > MAX_RULE_ITEMS {
        bail!("config: too many domain rules");
    }
    for d in domains.iter().chain(&exact_domains) {
        if !valid_domain(d) {
            bail!("config: a rule domain is not a plain domain name");
        }
    }
    let mut process_names = Vec::new();
    let mut process_paths = Vec::new();
    let mut block_quic = false;
    for rule in v.pointer("/route/rules").and_then(|r| r.as_array()).into_iter().flatten() {
        if rule.get("action").and_then(Value::as_str) == Some("reject")
            && rule.get("network").and_then(Value::as_str) == Some("udp")
            && rule.get("port").and_then(Value::as_u64) == Some(443)
        {
            block_quic = true;
        }
        if rule.get("outbound").and_then(|o| o.as_str()) == Some("egress") {
            if let Some(p) = rule.get("process_name") {
                process_names = string_list(Some(p), "process_name")?;
            }
            if let Some(p) = rule.get("process_path") {
                process_paths = string_list(Some(p), "process_path")?;
            }
        }
    }
    if !process_names.iter().chain(&process_paths).all(|p| valid_process_value(p)) {
        bail!("config: process rule values must be non-empty text without control characters");
    }

    // Legacy dual-stack configs always carry a STUN rule. Exit DNS also needs IPv6 when STUN is direct.
    let exit_dns = v.pointer("/dns/final").and_then(Value::as_str) == Some("exit-dns");
    let stun = if v.pointer("/inbounds/0/address/1").and_then(Value::as_str) == Some(TUN_IPV6_ADDRESS)
        && (!exit_dns || v["route"]["rules"][STUN_RULE_INDEX]["protocol"] == "stun") {
        let rule = v["route"]["rules"].get(STUN_RULE_INDEX).ok_or_else(|| anyhow!("config: missing STUN rule"))?;
        if rule.get("network").and_then(Value::as_str) != Some("udp")
            || rule.get("protocol").and_then(Value::as_str) != Some("stun")
        {
            bail!("config: expected the UDP STUN rule after DNS hijack");
        }
        match (rule.get("outbound").and_then(Value::as_str), rule.get("action").and_then(Value::as_str)) {
            (Some("egress"), None) => Some(StunPolicy::Proxy),
            (None, Some("reject")) => Some(StunPolicy::Reject),
            _ => bail!("config: invalid STUN rule"),
        }
    } else {
        None
    };

    let dns = v.pointer("/dns/servers/1").ok_or_else(|| anyhow!("config: missing DNS resolver"))?;
    let resolver = match dns.get("type").and_then(|t| t.as_str()) {
        Some("tcp") if exit_dns && server.parse::<IpAddr>().is_ok() => Resolver::Exit,
        Some("dhcp") => Resolver::Dhcp,
        Some("local") => Resolver::Local,
        Some("udp") => Resolver::Udp(
            s(dns, "/server")?.parse().map_err(|_| anyhow!("config: direct DNS server must be an IP address"))?,
        ),
        _ => bail!("config: unsupported DNS resolver or unpinned exit"),
    };

    Ok(TunnelSpec {
        #[cfg(target_os = "macos")]
        native_peers: crate::native_peers::Policy::from_config(v)?,
        server,
        server_port: port as u16,
        uuid: uuid.to_ascii_lowercase(),
        server_name,
        fingerprint,
        public_key,
        short_id,
        domains,
        exact_domains,
        process_names,
        process_paths,
        block_quic,
        stun,
        resolver,
    })
}

// ---- rendering (mirror of egress/gen.py build_client, mode "app") ----------------------------------------

fn with(mut base: Value, extra: Value) -> Value {
    if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

fn resolver(resolver: &Resolver) -> Value {
    match resolver {
        Resolver::Exit => json!({"type": "tcp", "tag": "exit-dns", "server": EXIT_DNS_ADDRESS, "detour": "egress"}),
        Resolver::Dhcp => json!({"type": "dhcp", "tag": "direct-dns"}),
        Resolver::Local => json!({"type": "local", "tag": "direct-dns"}),
        Resolver::Udp(ip) => json!({"type": "udp", "tag": "direct-dns", "server": ip.to_string()}),
    }
}

pub(crate) fn egress_outbound(spec: &TunnelSpec) -> Value {
    json!({
        "type": "vless", "tag": "egress", "server": spec.server, "server_port": spec.server_port,
        "uuid": spec.uuid, "flow": FLOW,
        "tls": {"enabled": true, "server_name": spec.server_name,
                "utls": {"enabled": true, "fingerprint": spec.fingerprint},
                "reality": {"enabled": true, "public_key": spec.public_key, "short_id": spec.short_id}}
    })
}

pub(crate) fn egress_fingerprint(outbound: &Value) -> String {
    format!("{:x}", Sha256::digest(outbound.to_string().as_bytes()))
}

/// An unprivileged fetch config whose only outbound matches the supervisor's active exit.
pub fn render_exit_probe(client_config: &[u8], active_egress: &str) -> Result<Value> {
    let spec = extract(&serde_json::from_slice(client_config).context("config is not JSON")?)?;
    let outbound = egress_outbound(&spec);
    if egress_fingerprint(&outbound) != active_egress {
        bail!("the client config does not match the active exit");
    }
    Ok(probe_config(&spec, outbound))
}

/// Build a one-outbound probe from a validated, separately synchronized route.
pub fn render_route_probe(client_config: &[u8]) -> Result<Value> {
    let spec = extract(&serde_json::from_slice(client_config).context("config is not JSON")?)?;
    Ok(probe_config(&spec, egress_outbound(&spec)))
}

pub(crate) fn probe_config(spec: &TunnelSpec, outbound: Value) -> Value {
    json!({
        "log": {"disabled": true},
        "outbounds": [outbound],
        "dns": {"servers": [resolver(spec.resolver.for_host())], "final": spec.resolver.tag()},
        "route": {"final": "egress", "auto_detect_interface": true, "default_domain_resolver": spec.resolver.tag()}
    })
}

pub(crate) fn render_for_host(spec: &TunnelSpec, cache_path: Option<&Path>) -> Value {
    let mut config = render(spec, cache_path);
    config["dns"]["servers"][1] = resolver(spec.resolver.for_host());
    config
}

/// The sing-box config for a spec. `cache_path` is set only for the protected copy the supervisor runs.
pub fn render(spec: &TunnelSpec, cache_path: Option<&Path>) -> Value {
    let mut dns_rules = Vec::new();
    let mut matchers = Vec::new();
    for (kind, domains) in [("domain_suffix", &spec.domains), ("domain", &spec.exact_domains)] {
        if domains.is_empty() {
            continue;
        }
        dns_rules.push(json!({(kind): domains, "query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"}));
        let mut fake = json!({(kind): domains, "server": "fakeip"});
        if spec.resolver == Resolver::Exit { fake["query_type"] = json!(["A"]); }
        dns_rules.push(fake);
        matchers.push(json!({(kind): domains}));
    }
    matchers.push(json!({"ip_cidr": [FAKEIP_RANGE]}));
    if !spec.process_names.is_empty() {
        matchers.push(json!({"process_name": spec.process_names}));
    }
    if !spec.process_paths.is_empty() {
        matchers.push(json!({"process_path": spec.process_paths}));
    }
    let mut route_rules = vec![json!({"action": "sniff"}), json!({"protocol": "dns", "action": "hijack-dns"})];
    let mut addresses = vec![TUN_ADDRESS];
    if spec.stun.is_some() || spec.resolver == Resolver::Exit {
        addresses.push(TUN_IPV6_ADDRESS);
    }
    if let Some(policy) = spec.stun {
        route_rules.push(match policy {
            StunPolicy::Proxy => json!({"network": "udp", "protocol": "stun", "outbound": "egress"}),
            StunPolicy::Reject => json!({"network": "udp", "protocol": "stun", "action": "reject"}),
        });
    }
    if spec.resolver == Resolver::Exit {
        route_rules.push(json!({"port": 53, "action": "hijack-dns"}));
        route_rules.push(json!({"port": 853, "outbound": "egress"}));
    }
    if spec.block_quic {
        for m in &matchers {
            route_rules.push(with(m.clone(), json!({"network": "udp", "port": 443, "action": "reject"})));
        }
    }
    for m in &matchers {
        route_rules.push(with(m.clone(), json!({"outbound": "egress"})));
    }
    let mut cache = json!({"enabled": true, "store_fakeip": true});
    if let Some(p) = cache_path {
        cache["path"] = json!(p.display().to_string());
    }
    let mut tun = json!({"type": "tun", "tag": "tun-in", "address": addresses, "auto_route": true,
                         "stack": "mixed", "strict_route": true});
    if spec.resolver == Resolver::Exit { tun["dns_mode"] = "hijack".into(); }
    json!({
        "log": {"level": "warn", "timestamp": true},
        "inbounds": [tun],
        "outbounds": [
            egress_outbound(spec),
            {"type": "direct", "tag": "direct"}
        ],
        "route": {"rules": route_rules, "final": "direct", "auto_detect_interface": true,
                  "default_domain_resolver": spec.resolver.tag(), "find_process": true},
        "dns": {"servers": [{"type": "fakeip", "tag": "fakeip", "inet4_range": FAKEIP_RANGE}, resolver(&spec.resolver)],
                "rules": dns_rules, "final": spec.resolver.tag()},
        "experimental": {"cache_file": cache}
    })
}
