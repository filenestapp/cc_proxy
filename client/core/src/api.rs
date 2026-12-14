//! Control plane client API (`/v1/*`).

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub token: String,
    pub user: String,
    pub device: String,
    pub egress_ip: Option<String>,
    pub entry: Option<Entry>,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Me {
    pub user: String,
    #[serde(default)]
    pub login_username: Option<String>,
    pub device: String,
    pub egress_ip: Option<String>,
    pub entry: Option<Entry>,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Deserialize)]
pub struct ServicePings {
    pub host: String,
    pub entry: Entry,
    pub egress_ip: String,
    pub readings: Vec<ServicePingSample>,
    pub exit_time_zone: Option<ExitTimeZone>,
}

#[derive(Deserialize)]
pub struct ExitTimeZone {
    pub name: String,
    pub valid_for_ms: u64,
}

#[derive(Deserialize)]
pub struct ServicePingSample {
    pub target: String,
    pub latency_ms: Option<f64>,
    pub valid_for_ms: u64,
}

/// Result of polling the config.
#[derive(Debug)]
pub enum ConfigFetch {
    /// New content, with its ETag.
    Changed { etag: String, body: Vec<u8> },
    /// Same as the ETag we sent.
    NotModified,
    /// The device token no longer works: signed out elsewhere, revoked, or the password was reset.
    Unauthorized,
    /// Signed in, but no exit IP is bound to the user (yet).
    Unassigned(String),
}

/// Result of polling the XTCP visitor settings.
#[derive(Debug)]
pub enum VisitorFetch {
    Changed { etag: String, body: Vec<u8> },
    NotModified,
    /// 204: the exit host uses the public entry, no visitor is needed.
    NotNeeded,
    Unauthorized,
    /// 409: no visitor can be given (no exit, no mapping, or the host is misconfigured). Carries the reason.
    Unavailable(String),
    /// 404: a control plane from before issue #61, without the endpoint. It cannot hand out a visitor, so the client
    /// keeps the previous behaviour: a public-entry host works as before, an XTCP host needs a hand-run visitor.
    Unsupported,
}

#[derive(Debug)]
pub enum RelayFetch {
    Changed { etag: String, body: Vec<u8> },
    NotModified,
    NotAvailable,
    Unauthorized,
    Unavailable(String),
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionAccess {
    pub plan: Option<String>,
    pub status: String,
    pub period_end: Option<f64>,
    #[serde(default)]
    pub cancel_at_period_end: bool,
    pub allowed: bool,
    pub reason: Option<String>,
    pub epoch: i64,
}

#[derive(Debug)]
pub struct SubscriptionDenied(pub SubscriptionAccess);

impl std::fmt::Display for SubscriptionDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Proxy access was denied for this subscription.")
    }
}

impl std::error::Error for SubscriptionDenied {}

pub enum SubscriptionCheck {
    Current { access: SubscriptionAccess, etag: String },
    Unchanged,
    Unauthorized,
    Unsupported,
}

#[derive(Debug)]
pub enum LoginError {
    WrongCredentials,
    TooManyAttempts,
    Subscription(SubscriptionAccess),
    Rejected(String),
    Network(String),
}

impl std::error::Error for LoginError {}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginError::WrongCredentials => write!(f, "Incorrect username or password."),
            LoginError::TooManyAttempts => write!(f, "Too many sign-in attempts. Try again later."),
            LoginError::Subscription(access) => {
                let message = match access.reason.as_deref() {
                    Some("payment_failed") => "The subscription payment failed.",
                    Some("payment_pending") => "The subscription payment is pending.",
                    Some("setup_pending") => "The subscription is active. The exit is being prepared.",
                    _ => "There is no active subscription.",
                };
                f.write_str(message)
            }
            LoginError::Rejected(m) => write!(f, "{m}"),
            LoginError::Network(m) => write!(f, "Could not reach the control plane: {m}"),
        }
    }
}

pub struct Api {
    base: String,
    agent: ureq::Agent,
}

fn error_message(resp: ureq::Response) -> String {
    let status = resp.status();
    resp.into_json::<serde_json::Value>()
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
        .unwrap_or_else(|| format!("HTTP {status}"))
}

fn subscription_problem(resp: ureq::Response) -> (Option<SubscriptionAccess>, String) {
    #[derive(Deserialize)]
    struct Problem {
        subscription: Option<SubscriptionAccess>,
        error: Option<String>,
    }
    let status = resp.status();
    match resp.into_json::<Problem>() {
        Ok(problem) => (problem.subscription, problem.error.unwrap_or_else(|| format!("HTTP {status}"))),
        Err(_) => (None, format!("HTTP {status}")),
    }
}

fn proxy_rejection(resp: ureq::Response) -> anyhow::Error {
    let (access, message) = subscription_problem(resp);
    access.map_or_else(|| anyhow!(message), |access| anyhow::Error::new(SubscriptionDenied(access)))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelaySummary {
    pub id: u64,
    pub revision: u64,
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub region: Option<String>,
    pub exit_state: String,
    #[serde(default)]
    pub hops: Vec<RelayHop>,
    #[serde(default)]
    pub legacy_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHop {
    pub name: String,
    pub region: Option<String>,
}

impl Api {
    pub fn new(base: &str) -> Result<Self> {
        let base = base.trim().trim_end_matches('/').to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(anyhow!("server address must start with https:// (or http:// for local testing)"));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("aifree/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Api { base, agent })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn login(&self, username: &str, password: &str, device: &str, platform: &str) -> Result<LoginResponse, LoginError> {
        let body = serde_json::json!({"username": username, "password": password, "device": device, "platform": platform});
        match self.agent.post(&format!("{}/v1/login", self.base)).send_json(body) {
            Ok(resp) => resp.into_json().map_err(|e| LoginError::Network(e.to_string())),
            Err(ureq::Error::Status(401, _)) => Err(LoginError::WrongCredentials),
            Err(ureq::Error::Status(429, _)) => Err(LoginError::TooManyAttempts),
            Err(ureq::Error::Status(403, resp)) => {
                let (access, message) = subscription_problem(resp);
                Err(access.map_or(LoginError::Rejected(message), LoginError::Subscription))
            }
            Err(ureq::Error::Status(_, resp)) => Err(LoginError::Rejected(error_message(resp))),
            Err(e) => Err(LoginError::Network(e.to_string())),
        }
    }

    pub fn me(&self, token: &str) -> Result<Option<Me>> {
        match self.agent.get(&format!("{}/v1/me", self.base)).set("Authorization", &format!("Bearer {token}")).call() {
            Ok(resp) => Ok(Some(resp.into_json()?)),
            Err(ureq::Error::Status(401, _)) => Ok(None),
            Err(ureq::Error::Status(_, resp)) => Err(anyhow!(error_message(resp))),
            Err(e) => Err(anyhow!(e)).context("contacting control plane"),
        }
    }

    pub fn subscription_access(&self, token: &str, etag: Option<&str>) -> Result<SubscriptionCheck> {
        #[derive(Deserialize)]
        struct Reply {
            subscription: SubscriptionAccess,
        }
        let mut req = self.agent.get(&format!("{}/v1/subscription-access", self.base))
            .set("Authorization", &format!("Bearer {token}"));
        if let Some(etag) = etag {
            req = req.query("wait", "1").set("If-None-Match", etag);
        }
        match req.call() {
            Ok(resp) if resp.status() == 304 => Ok(SubscriptionCheck::Unchanged),
            Ok(resp) => {
                let etag = resp.header("ETag").context("subscription status is missing its ETag")?.to_owned();
                let reply: Reply = resp.into_json()?;
                Ok(SubscriptionCheck::Current { access: reply.subscription, etag })
            }
            Err(ureq::Error::Status(304, _)) => Ok(SubscriptionCheck::Unchanged),
            Err(ureq::Error::Status(401, _)) => Ok(SubscriptionCheck::Unauthorized),
            Err(ureq::Error::Status(404, _)) => Ok(SubscriptionCheck::Unsupported),
            Err(error) => Err(anyhow!(error)).context("checking subscription access"),
        }
    }

    pub fn config(&self, token: &str, mode: &str, etag: Option<&str>, exit_dns: bool) -> Result<ConfigFetch> {
        let mut req = self
            .agent
            .get(&format!("{}/v1/config", self.base))
            .query("mode", mode)
            .set("Authorization", &format!("Bearer {token}"));
        if mode != "proxy" {
            req = req.query("exact_domains", "1");
        }
        if mode == "app" {
            req = req.query("stun", "1");
            #[cfg(target_os = "macos")]
            {
                req = req.query("native_peers", "1");
            }
            if exit_dns { req = req.query("exit_dns", "1"); }
        }
        if let Some(tag) = etag {
            req = req.set("If-None-Match", tag);
        }
        match req.call() {
            Ok(resp) if resp.status() == 304 => Ok(ConfigFetch::NotModified),
            Ok(resp) => {
                let etag = resp.header("ETag").unwrap_or_default().to_string();
                let mut body = Vec::new();
                std::io::Read::read_to_end(&mut resp.into_reader(), &mut body)?;
                let config = serde_json::from_slice::<serde_json::Value>(&body).context("config is not JSON")?;
                #[cfg(target_os = "macos")]
                crate::native_peers::Policy::from_config(&config)?;
                #[cfg(not(target_os = "macos"))]
                drop(config);
                Ok(ConfigFetch::Changed { etag, body })
            }
            Err(ureq::Error::Status(304, _)) => Ok(ConfigFetch::NotModified),
            Err(ureq::Error::Status(401, _)) => Ok(ConfigFetch::Unauthorized),
            Err(ureq::Error::Status(409, resp)) => Ok(ConfigFetch::Unassigned(error_message(resp))),
            Err(ureq::Error::Status(403, resp)) => Err(proxy_rejection(resp)),
            Err(ureq::Error::Status(_, resp)) => Err(anyhow!(error_message(resp))),
            Err(e) => Err(anyhow!(e)).context("contacting control plane"),
        }
    }

    /// `GET /v1/xtcp-visitor`: this device's XTCP visitor settings. The body holds the frps token: never log it.
    pub fn xtcp_visitor(&self, token: &str, etag: Option<&str>, exit_dns: bool) -> Result<VisitorFetch> {
        let mut req = self.agent.get(&format!("{}/v1/xtcp-visitor", self.base)).set("Authorization", &format!("Bearer {token}"));
        if exit_dns { req = req.query("exit_dns", "1"); }
        if let Some(tag) = etag {
            req = req.set("If-None-Match", tag);
        }
        match req.call() {
            Ok(resp) if resp.status() == 304 => Ok(VisitorFetch::NotModified),
            Ok(resp) if resp.status() == 204 => Ok(VisitorFetch::NotNeeded),
            Ok(resp) => {
                let etag = resp.header("ETag").unwrap_or_default().to_string();
                let mut body = Vec::new();
                std::io::Read::read_to_end(&mut std::io::Read::take(resp.into_reader(), 1 << 20), &mut body)?;
                Ok(VisitorFetch::Changed { etag, body })
            }
            Err(ureq::Error::Status(304, _)) => Ok(VisitorFetch::NotModified),
            Err(ureq::Error::Status(401, _)) => Ok(VisitorFetch::Unauthorized),
            Err(ureq::Error::Status(409, resp)) => Ok(VisitorFetch::Unavailable(error_message(resp))),
            Err(ureq::Error::Status(403, resp)) => Err(proxy_rejection(resp)),
            Err(ureq::Error::Status(404, _)) => Ok(VisitorFetch::Unsupported),
            Err(ureq::Error::Status(_, resp)) => Err(anyhow!(error_message(resp))),
            Err(e) => Err(anyhow!(e)).context("contacting control plane"),
        }
    }

    /// Enable the optional exit-local responder for this device.
    pub fn enable_exit_latency(&self, token: &str) -> Result<bool> {
        match self.agent.post(&format!("{}/v1/route-latency/enable", self.base))
            .set("Authorization", &format!("Bearer {token}")).send_json(serde_json::json!({})) {
            Ok(_) => Ok(true),
            Err(ureq::Error::Status(404, _)) => Ok(false),
            Err(error) => Err(anyhow!(error)).context("enabling exit latency"),
        }
    }

    pub fn service_pings(&self, token: &str) -> Result<Option<ServicePings>> {
        let request = self.agent.get(&format!("{}/v1/service-pings", self.base))
            .set("Authorization", &format!("Bearer {token}"))
            .timeout(Duration::from_secs(5));
        match request.call() {
            Ok(response) if response.status() == 204 => Ok(None),
            Ok(response) => {
                let body = std::io::Read::take(response.into_reader(), 4096);
                Ok(Some(serde_json::from_reader(body)?))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(error) => Err(anyhow!(error)).context("fetching exit service pings"),
        }
    }

    /// Read Ping samples using a local forward while retaining the original HTTPS origin.
    #[cfg(windows)]
    pub fn service_pings_at(
        &self,
        token: &str,
        listener: std::net::SocketAddr,
    ) -> Result<Option<ServicePings>> {
        anyhow::ensure!(
            self.base.starts_with("https://") && listener.ip().is_loopback(),
            "service Ping forwarding requires HTTPS and a loopback listener"
        );
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .try_proxy_from_env(false)
            .resolver(move |_: &str| Ok(vec![listener]))
            .user_agent(concat!("aifree/", env!("CARGO_PKG_VERSION")))
            .build();
        Self { base: self.base.clone(), agent }.service_pings(token)
    }

    pub fn relay_summary(&self, token: &str, chained: bool) -> Result<Option<RelaySummary>> {
        let mut request = self.agent.get(&format!("{}/v1/relay-route", self.base)).query("view", "summary")
            .set("Authorization", &format!("Bearer {token}"));
        if chained { request = request.query("route", "chain"); }
        match request.call() {
            Ok(response) if response.status() == 204 => Ok(None),
            Ok(response) => {
                let view: RelaySummary = serde_json::from_reader(std::io::Read::take(response.into_reader(), 1 << 20))?;
                let matches_path = if chained { view.hops.len() >= 2 } else { view.hops.is_empty() };
                Ok(matches_path.then_some(view))
            }
            Err(ureq::Error::Status(401 | 404 | 409, _)) => Ok(None),
            Err(error) => Err(anyhow!(error)).context("fetching available relay"),
        }
    }

    pub fn relay_paths(&self, token: &str) -> Result<Option<Vec<RelaySummary>>> {
        let request = self.agent.get(&format!("{}/v1/relay-paths", self.base))
            .set("Authorization", &format!("Bearer {token}"));
        match request.call() {
            Ok(response) => Ok(Some(serde_json::from_reader(std::io::Read::take(response.into_reader(), 1 << 20))?)),
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(error) => Err(anyhow!(error)).context("fetching available relay paths"),
        }
    }

    pub fn relay_route(&self, token: &str, etag: Option<&str>, chained: bool, route_id: Option<u64>, exit_dns: bool) -> Result<RelayFetch> {
        let mut req = self.agent.get(&format!("{}/v1/relay-route", self.base)).set("Authorization", &format!("Bearer {token}"));
        if chained { req = req.query("route", "chain"); }
        if let Some(id) = route_id { req = req.query("route_id", &id.to_string()); }
        if exit_dns { req = req.query("exit_dns", "1"); }
        if let Some(tag) = etag { req = req.set("If-None-Match", tag); }
        match req.call() {
            Ok(resp) if resp.status() == 304 => Ok(RelayFetch::NotModified),
            Ok(resp) if resp.status() == 204 => Ok(RelayFetch::NotAvailable),
            Ok(resp) => {
                let etag = resp.header("ETag").unwrap_or_default().to_string();
                let mut body = Vec::new();
                std::io::Read::read_to_end(&mut std::io::Read::take(resp.into_reader(), 1 << 20), &mut body)?;
                Ok(RelayFetch::Changed { etag, body })
            }
            Err(ureq::Error::Status(304, _)) => Ok(RelayFetch::NotModified),
            Err(ureq::Error::Status(204, _)) => Ok(RelayFetch::NotAvailable),
            Err(ureq::Error::Status(401, _)) => Ok(RelayFetch::Unauthorized),
            Err(ureq::Error::Status(404, _)) => Ok(RelayFetch::Unsupported),
            Err(ureq::Error::Status(409, resp)) => Ok(RelayFetch::Unavailable(error_message(resp))),
            Err(ureq::Error::Status(403, resp)) => Err(proxy_rejection(resp)),
            Err(ureq::Error::Status(_, resp)) => Err(anyhow!(error_message(resp))),
            Err(e) => Err(anyhow!(e)).context("contacting control plane"),
        }
    }

    pub fn logout(&self, token: &str) -> Result<()> {
        match self.agent.post(&format!("{}/v1/logout", self.base)).set("Authorization", &format!("Bearer {token}")).call() {
            Ok(_) | Err(ureq::Error::Status(401, _)) => Ok(()),
            Err(ureq::Error::Status(_, resp)) => Err(anyhow!(error_message(resp))),
            Err(e) => Err(anyhow!(e)).context("contacting control plane"),
        }
    }
}
